use anyhow::{bail, Context, Result};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Maximum config file size (1 MB) to prevent YAML/TOML bomb attacks
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

/// Read an opened config file with a strict byte limit (avoids TOCTOU and protects against FIFOs/bombs).
fn read_bounded_file(file: File, path: &str, max_bytes: u64) -> Result<String> {
    let mut content = String::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read config file: {}", path))?;
    if content.len() as u64 > max_bytes {
        bail!(
            "Config file too large (> {} bytes). Possible config bomb attack.",
            max_bytes
        );
    }
    Ok(content)
}

/// Read a config file with a strict byte limit (avoids TOCTOU and protects against FIFOs/bombs).
fn read_bounded(path: &str, max_bytes: u64) -> Result<String> {
    let file = File::open(path).with_context(|| format!("Failed to open config file: {}", path))?;
    read_bounded_file(file, path, max_bytes)
}

/// Atomically write config contents.
///
/// For new files, uses owner-only permissions (0600 on Unix).
/// When replacing an existing file on Unix, preserves its owner, group, and
/// mode (e.g. `root:aegis 0640`) on the temp file before rename so privileged
/// updates (`sudo aegis-cli allow add` / `save`) never lock out the daemon.
fn write_atomic_secure(path: &str, content: &[u8]) -> Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = format!("{}.tmp.{}.{}", path, std::process::id(), nanos);
    let prev_meta = std::fs::metadata(path).ok();
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_res = (|| -> Result<()> {
        let mut file = options
            .open(&tmp_path)
            .with_context(|| format!("Failed to create temp config file: {}", tmp_path))?;
        file.write_all(content)
            .with_context(|| format!("Failed to write temp config file: {}", tmp_path))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync temp config file: {}", tmp_path))?;
        drop(file);
        #[cfg(unix)]
        if let Some(prev) = prev_meta.as_ref() {
            use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
            let tmp_meta = std::fs::metadata(&tmp_path)
                .with_context(|| format!("Failed to stat temp config file: {}", tmp_path))?;
            let target_uid = (prev.uid() != tmp_meta.uid()).then_some(prev.uid());
            let target_gid = (prev.gid() != tmp_meta.gid()).then_some(prev.gid());
            if target_uid.is_some() || target_gid.is_some() {
                chown(&tmp_path, target_uid, target_gid).with_context(|| {
                    format!(
                        "Failed to preserve owner/group on temp config file: {}",
                        tmp_path
                    )
                })?;
            }
            std::fs::set_permissions(
                &tmp_path,
                std::fs::Permissions::from_mode(prev.mode() & 0o777),
            )
            .with_context(|| {
                format!("Failed to preserve mode on temp config file: {}", tmp_path)
            })?;
        }
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("Failed to replace config file: {}", path))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub egress_rules: Vec<EgressRule>,
    #[serde(default)]
    pub egress_cidrs: Vec<EgressCidrRule>,
    #[serde(default)]
    pub remote_log: Option<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
}

/// Dual-stack ingress rule target: IPv4/IPv6 host or normalized CIDR prefix (R3/T03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleTarget {
    V4Host(Ipv4Addr),
    V4Cidr { addr: Ipv4Addr, prefix: u8 },
    V6Host(Ipv6Addr),
    V6Cidr { addr: Ipv6Addr, prefix: u8 },
}

fn normalize_v4_prefix(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let raw = u32::from(addr);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    Ipv4Addr::from(raw & mask)
}

fn normalize_v6_prefix(addr: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mut bytes = addr.octets();
    let full_bytes = (prefix / 8) as usize;
    let remaining_bits = prefix % 8;
    if full_bytes < bytes.len() {
        if remaining_bits == 0 {
            bytes[full_bytes] = 0;
        } else {
            bytes[full_bytes] &= u8::MAX << (8 - remaining_bits);
        }
        for b in &mut bytes[full_bytes + 1..] {
            *b = 0;
        }
    }
    Ipv6Addr::from(bytes)
}

impl RuleTarget {
    pub fn is_cidr(&self) -> bool {
        matches!(self, Self::V4Cidr { .. } | Self::V6Cidr { .. })
    }

    pub fn is_protected_manual_target(&self) -> bool {
        match *self {
            Self::V4Host(ip) => ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast(),
            Self::V4Cidr { addr, .. } => {
                addr.is_unspecified() || addr.is_loopback() || addr.is_broadcast()
            }
            Self::V6Host(ip) => ip.is_unspecified() || ip.is_loopback(),
            Self::V6Cidr { addr, .. } => addr.is_unspecified() || addr.is_loopback(),
        }
    }
}

impl FromStr for RuleTarget {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!("empty rule target");
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .with_context(|| format!("invalid CIDR address '{ip_part}' in '{trimmed}'"))?;
            if !prefix_part.bytes().all(|b| b.is_ascii_digit()) || prefix_part.is_empty() {
                bail!("invalid CIDR prefix '{prefix_part}' in '{trimmed}'");
            }
            let prefix: u8 = prefix_part
                .parse()
                .with_context(|| format!("invalid CIDR prefix '{prefix_part}' in '{trimmed}'"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix == 0 || prefix > 32 {
                        bail!(
                            "invalid IPv4 CIDR prefix '/{prefix}' in '{trimmed}' (expected 1..=32)"
                        );
                    }
                    if prefix == 32 {
                        Ok(Self::V4Host(v4))
                    } else {
                        Ok(Self::V4Cidr {
                            addr: normalize_v4_prefix(v4, prefix),
                            prefix,
                        })
                    }
                }
                IpAddr::V6(v6) => {
                    if prefix == 0 || prefix > 128 {
                        bail!("invalid IPv6 CIDR prefix '/{prefix}' in '{trimmed}' (expected 1..=128)");
                    }
                    if prefix == 128 {
                        Ok(Self::V6Host(v6))
                    } else {
                        Ok(Self::V6Cidr {
                            addr: normalize_v6_prefix(v6, prefix),
                            prefix,
                        })
                    }
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .with_context(|| format!("invalid IP address '{trimmed}'"))?;
            Ok(match ip {
                IpAddr::V4(v4) => Self::V4Host(v4),
                IpAddr::V6(v6) => Self::V6Host(v6),
            })
        }
    }
}

impl fmt::Display for RuleTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4Host(ip) => write!(f, "{ip}"),
            Self::V4Cidr { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::V6Host(ip) => write!(f, "{ip}"),
            Self::V6Cidr { addr, prefix } => write!(f, "{addr}/{prefix}"),
        }
    }
}

impl Serialize for RuleTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RuleTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(D::Error::custom)
    }
}

impl From<Ipv4Addr> for RuleTarget {
    fn from(ip: Ipv4Addr) -> Self {
        Self::V4Host(ip)
    }
}

impl From<Ipv6Addr> for RuleTarget {
    fn from(ip: Ipv6Addr) -> Self {
        Self::V6Host(ip)
    }
}

impl From<IpAddr> for RuleTarget {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4Host(v4),
            IpAddr::V6(v6) => Self::V6Host(v6),
        }
    }
}

impl PartialEq<Ipv4Addr> for RuleTarget {
    fn eq(&self, other: &Ipv4Addr) -> bool {
        matches!(self, Self::V4Host(ip) if ip == other)
    }
}

impl PartialEq<Ipv6Addr> for RuleTarget {
    fn eq(&self, other: &Ipv6Addr) -> bool {
        matches!(self, Self::V6Host(ip) if ip == other)
    }
}

impl PartialEq<IpAddr> for RuleTarget {
    fn eq(&self, other: &IpAddr) -> bool {
        match (*self, *other) {
            (Self::V4Host(a), IpAddr::V4(b)) => a == b,
            (Self::V6Host(a), IpAddr::V6(b)) => a == b,
            _ => false,
        }
    }
}

impl PartialEq<&str> for RuleTarget {
    fn eq(&self, other: &&str) -> bool {
        other
            .parse::<RuleTarget>()
            .is_ok_and(|parsed| self == &parsed)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub ip: RuleTarget,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub proto: String, // "tcp", "udp", "icmp", "icmpv6" or numeric
    #[serde(default)]
    pub advanced: AdvancedConfig,
    #[serde(default)]
    pub webhooks: WebhooksConfig,
    #[serde(default = "default_action")]
    pub action: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub ip: IpAddr,
    #[serde(default = "default_action")]
    pub action: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct EgressCidrRule {
    pub cidr: String,
    #[serde(default = "default_action")]
    pub action: String,
}

fn default_action() -> String {
    "drop".to_string()
}

impl Config {
    /// Parse and strictly validate a YAML rules configuration string.
    pub fn parse_yaml_str(content: &str) -> Result<Self> {
        let config: Config =
            serde_yaml::from_str(content).context("Failed to parse YAML config")?;
        for (idx, rule) in config.rules.iter().enumerate() {
            let proto =
                parse_proto_strict(&rule.proto).with_context(|| format!("rules[{idx}].proto"))?;
            if rule.ip.is_cidr() && (rule.port != 0 || proto != 0) {
                bail!(
                    "rules[{idx}]: CIDR target '{}' cannot specify port or proto (LPM trie matches source prefix only)",
                    rule.ip
                );
            }
        }
        Ok(config)
    }

    pub fn load(path: &str) -> Result<Self> {
        let content = read_bounded(path, MAX_CONFIG_SIZE)?;
        Self::parse_yaml_str(&content)
    }

    pub fn save(&self, path: &str) -> Result<()> {
        let content = serde_yaml::to_string(self).context("Failed to serialize YAML config")?;
        write_atomic_secure(path, content.as_bytes())
    }
}

/// Load startup YAML rules config strictly (R1/R2/T06).
///
/// Missing file returns an empty `Config`; any read/size/parse/unknown-field/proto
/// error returns `Err` so startup refuses to run with a silently dropped policy.
pub fn load_startup_rules_config(path: &str) -> Result<Config> {
    match File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e).with_context(|| format!("Failed to open config file: {}", path)),
        Ok(file) => {
            let content = read_bounded_file(file, path, MAX_CONFIG_SIZE)?;
            Config::parse_yaml_str(&content)
        }
    }
}

/// Parsed dual-stack blocklist rule with strict target, port, and protocol normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedFlowRule {
    pub target: RuleTarget,
    pub dst_port: u16,
    pub proto: u8,
}

impl ParsedFlowRule {
    pub fn to_v4_flow_key(&self) -> Option<aegis_common::FlowKey> {
        match self.target {
            RuleTarget::V4Host(ip) => Some(aegis_common::FlowKey {
                src_ip: u32::from(ip).to_be(),
                dst_port: self.dst_port,
                proto: self.proto,
                _pad: 0,
            }),
            _ => None,
        }
    }

    pub fn to_v6_flow_key(&self) -> Option<aegis_common::FlowKeyIpv6> {
        match self.target {
            RuleTarget::V6Host(ip) => Some(aegis_common::FlowKeyIpv6 {
                src_ip: ip.octets(),
                dst_port: self.dst_port,
                proto: self.proto,
                _pad: 0,
            }),
            _ => None,
        }
    }
}

/// Parse a protocol token strictly. Accepts `""`, `"0"`, `"any"`, `"*"`,
/// `"icmp"`, `"tcp"`, `"udp"`, `"icmpv6"`, or decimal `1..=255`.
pub fn parse_proto_strict(proto: &str) -> Result<u8> {
    let trimmed = proto.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "0" | "any" | "*" => Ok(0),
        "icmp" => Ok(1),
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmpv6" => Ok(58),
        other if !other.is_empty() && other.bytes().all(|b| b.is_ascii_digit()) => {
            let num: u8 = other.parse().with_context(|| {
                format!("invalid protocol '{proto}': expected 0..=255, any, *, or named protocol")
            })?;
            Ok(num)
        }
        _ => {
            bail!("invalid protocol '{proto}': expected tcp, udp, icmp, icmpv6, any, *, or 0..=255")
        }
    }
}

/// Parse a port token strictly. Accepts `""`, `"0"`, `"any"`, `"*"`, or decimal `1..=65535`.
pub fn parse_port_strict(port: &str) -> Result<u16> {
    let trimmed = port.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "0" | "any" | "*" => Ok(0),
        other if !other.is_empty() && other.bytes().all(|b| b.is_ascii_digit()) => {
            let num: u16 = other
                .parse()
                .with_context(|| format!("invalid port '{port}': expected 0..=65535, any, or *"))?;
            Ok(num)
        }
        _ => bail!("invalid port '{port}': expected 0..=65535, any, or *"),
    }
}

/// Parse a dual-stack rule triple `(ip-or-cidr, optional port, optional proto)` strictly.
pub fn parse_flow_rule_parts(
    ip_str: &str,
    port_str: Option<&str>,
    proto_str: Option<&str>,
) -> Result<ParsedFlowRule> {
    let target: RuleTarget = ip_str
        .trim()
        .parse()
        .with_context(|| format!("invalid IP or CIDR target '{ip_str}'"))?;
    let dst_port = match port_str {
        Some(s) => parse_port_strict(s)?,
        None => 0,
    };
    let proto = match proto_str {
        Some(s) => parse_proto_strict(s)?,
        None => 0,
    };
    if target.is_cidr() && (dst_port != 0 || proto != 0) {
        bail!(
            "CIDR target '{}' cannot specify port or proto (LPM trie matches source prefix only)",
            target
        );
    }
    Ok(ParsedFlowRule {
        target,
        dst_port,
        proto,
    })
}

pub fn proto_to_str(proto: u8) -> String {
    match proto {
        1 => "icmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        58 => "icmpv6".to_string(),
        _ => proto.to_string(),
    }
}

// =============================================================================
// SYSTEM CONFIG (TOML) — /etc/aegis/config.toml
// =============================================================================

const DEFAULT_SYSTEM_CONFIG: &str = "/etc/aegis/config.toml";

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AegisConfig {
    pub interface: String,
    pub modules: ModulesConfig,
    pub autoban: AutoBanConfig,
    pub feeds: FeedsConfig,
    pub logging: LoggingConfig,
    pub allowlist: AllowlistConfig,
    pub webhooks: WebhooksConfig,
    pub policy: PacketPolicyConfig,
}

/// Explicit packet-parsing policy toggles (R5/T08).
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct PacketPolicyConfig {
    /// Drop non-atomic IPv4 and IPv6 fragments (default: false -> inspect first frag, allow reassembly).
    pub drop_fragments: bool,
    /// Drop IPv4 packets carrying options (`IHL > 5`, e.g., IGMP Router Alert; default: false).
    pub drop_ipv4_options: bool,
    /// Drop IPv6 packets with an unrecognized Next Header value (default: true).
    pub drop_unknown_ipv6_next_header: bool,
}

impl Default for PacketPolicyConfig {
    fn default() -> Self {
        Self {
            drop_fragments: false,
            drop_ipv4_options: false,
            drop_unknown_ipv6_next_header: true,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesConfig {
    pub port_scan: bool,
    pub rate_limit: bool,
    pub threat_feeds: bool,
    pub scan_detect: bool,
    pub verbose: bool,
    pub entropy: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AutoBanConfig {
    pub enabled: bool,
    pub max_entries: usize,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FeedsConfig {
    pub enabled: bool,
    pub max_download_bytes: u64,
    pub refresh_interval_secs: u64,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
    /// Syslog destination for CEF export (e.g. "10.0.0.5:514")
    pub syslog_dest: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistConfig {
    pub ips: Vec<String>,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            interface: "eth0".into(),
            modules: ModulesConfig::default(),
            autoban: AutoBanConfig::default(),
            feeds: FeedsConfig::default(),
            logging: LoggingConfig::default(),
            allowlist: AllowlistConfig::default(),
            webhooks: WebhooksConfig::default(),
            policy: PacketPolicyConfig::default(),
        }
    }
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            port_scan: true,
            rate_limit: true,
            threat_feeds: true,
            scan_detect: true,
            verbose: false,
            entropy: false,
        }
    }
}

impl Default for AutoBanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: 512,
        }
    }
}

impl Default for FeedsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_download_bytes: 10 * 1024 * 1024,
            refresh_interval_secs: 3600,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
            syslog_dest: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct WebhooksConfig {
    pub enabled: bool,
    pub slack_url: String,
    pub pagerduty_key: String,
    pub generic_url: String,
    /// Minimum severity to trigger alert: "low", "medium", "high", "critical"
    pub min_severity: String,
}

impl Default for WebhooksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            slack_url: String::new(),
            pagerduty_key: String::new(),
            generic_url: String::new(),
            min_severity: "high".into(),
        }
    }
}

fn resolve_system_config_path<'a>(path: Option<&'a str>) -> (std::borrow::Cow<'a, str>, bool) {
    if let Some(explicit) = path {
        return (std::borrow::Cow::Borrowed(explicit), false);
    }
    if let Ok(env_path) = std::env::var("AEGIS_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return (std::borrow::Cow::Owned(trimmed.to_string()), true);
        }
    }
    (std::borrow::Cow::Borrowed(DEFAULT_SYSTEM_CONFIG), false)
}

/// Return the active system TOML config path, honoring `AEGIS_CONFIG`.
pub fn active_system_config_path() -> String {
    resolve_system_config_path(None).0.into_owned()
}

impl AegisConfig {
    /// Load TOML system config strictly (R2/T06).
    ///
    /// Missing file returns `Ok(Self::default())` for the default path; an explicit
    /// `AEGIS_CONFIG` path or any read, size, parse, or unknown-field error returns `Err`
    /// instead of silently substituting defaults.
    pub fn load(path: Option<&str>) -> anyhow::Result<Self> {
        let (config_path, fail_if_missing) = resolve_system_config_path(path);

        match File::open(config_path.as_ref()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !fail_if_missing => {
                Ok(Self::default())
            }
            Err(e) => Err(e).with_context(|| format!("Failed to open TOML config: {config_path}")),
            Ok(file) => {
                let content = read_bounded_file(file, config_path.as_ref(), MAX_CONFIG_SIZE)?;
                let cfg = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML config: {config_path}"))?;
                log::info!("System config loaded: {}", config_path);
                Ok(cfg)
            }
        }
    }

    pub fn save(&self, path: Option<&str>) -> anyhow::Result<()> {
        let (config_path, _) = resolve_system_config_path(path);
        let content = toml::to_string_pretty(self)?;
        write_atomic_secure(config_path.as_ref(), content.as_bytes())
    }

    pub fn load_strict(path: Option<&str>) -> anyhow::Result<Self> {
        let (config_path, _) = resolve_system_config_path(path);
        let content = read_bounded(config_path.as_ref(), MAX_CONFIG_SIZE)?;
        toml::from_str(&content)
            .with_context(|| format!("Failed to parse TOML config: {}", config_path))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AdvancedConfig {
    pub allow_all: bool,
    pub rate_limit: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proto_strict_valid_and_invalid() {
        assert_eq!(parse_proto_strict("").unwrap(), 0);
        assert_eq!(parse_proto_strict("0").unwrap(), 0);
        assert_eq!(parse_proto_strict("any").unwrap(), 0);
        assert_eq!(parse_proto_strict("*").unwrap(), 0);
        assert_eq!(parse_proto_strict("icmp").unwrap(), 1);
        assert_eq!(parse_proto_strict("tcp").unwrap(), 6);
        assert_eq!(parse_proto_strict("TCP").unwrap(), 6);
        assert_eq!(parse_proto_strict(" udp ").unwrap(), 17);
        assert_eq!(parse_proto_strict("icmpv6").unwrap(), 58);
        assert_eq!(parse_proto_strict("47").unwrap(), 47);
        assert_eq!(parse_proto_strict("255").unwrap(), 255);

        for bad in ["tpc", "sctp", "256", "-1", "+6", "tcp,udp", "foo"] {
            assert!(
                parse_proto_strict(bad).is_err(),
                "expected invalid proto '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn test_parse_port_strict_valid_and_invalid() {
        assert_eq!(parse_port_strict("").unwrap(), 0);
        assert_eq!(parse_port_strict("0").unwrap(), 0);
        assert_eq!(parse_port_strict("any").unwrap(), 0);
        assert_eq!(parse_port_strict("*").unwrap(), 0);
        assert_eq!(parse_port_strict("22").unwrap(), 22);
        assert_eq!(parse_port_strict(" 443 ").unwrap(), 443);
        assert_eq!(parse_port_strict("65535").unwrap(), 65535);

        for bad in ["ssh", "65536", "-1", "+22", "80,443"] {
            assert!(
                parse_port_strict(bad).is_err(),
                "expected invalid port '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn test_config_load_rejects_invalid_proto_in_yaml() {
        let yaml = r#"
rules:
  - ip: 198.51.100.1
    port: 22
    proto: tpc
    action: drop
"#;
        let path = write_temp_file(yaml.as_bytes(), "test_invalid_proto_yaml.yaml");
        let res = Config::load(&path);
        std::fs::remove_file(path).unwrap();
        assert!(res.is_err());
    }

    #[test]
    fn test_rule_target_v4_v6_host_and_cidr_parsing() {
        assert_eq!(
            "198.51.100.1".parse::<RuleTarget>().unwrap(),
            RuleTarget::V4Host(Ipv4Addr::new(198, 51, 100, 1))
        );
        assert_eq!(
            "198.51.100.1/32".parse::<RuleTarget>().unwrap(),
            RuleTarget::V4Host(Ipv4Addr::new(198, 51, 100, 1))
        );
        assert_eq!(
            "198.51.100.42/24".parse::<RuleTarget>().unwrap(),
            RuleTarget::V4Cidr {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                prefix: 24,
            }
        );
        assert_eq!(
            "2001:db8:dead::10".parse::<RuleTarget>().unwrap(),
            RuleTarget::V6Host("2001:db8:dead::10".parse().unwrap())
        );
        assert_eq!(
            "2001:db8:dead::10/128".parse::<RuleTarget>().unwrap(),
            RuleTarget::V6Host("2001:db8:dead::10".parse().unwrap())
        );
        assert_eq!(
            "2001:db8:beef:1234::99/48".parse::<RuleTarget>().unwrap(),
            RuleTarget::V6Cidr {
                addr: "2001:db8:beef::".parse().unwrap(),
                prefix: 48,
            }
        );

        for bad in [
            "",
            "not-an-ip",
            "10.0.0.0/0",
            "10.0.0.0/33",
            "2001:db8::/0",
            "2001:db8::/129",
            "2001:db8::/abc",
        ] {
            assert!(
                bad.parse::<RuleTarget>().is_err(),
                "expected invalid target '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn test_config_load_accepts_ipv6_host_and_cidr_and_rejects_cidr_with_port_or_proto() {
        let valid_yaml = r#"
rules:
  - ip: "2001:db8:dead::10"
    port: 22
    proto: tcp
    action: drop
  - ip: "2001:db8:beef::/48"
    action: drop
"#;
        let cfg = Config::parse_yaml_str(valid_yaml).unwrap();
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].ip, "2001:db8:dead::10");
        assert_eq!(cfg.rules[1].ip, "2001:db8:beef::/48");

        let cidr_port = r#"
rules:
  - ip: "2001:db8:beef::/48"
    port: 22
    action: drop
"#;
        assert!(Config::parse_yaml_str(cidr_port).is_err());

        let cidr_proto = r#"
rules:
  - ip: "198.51.100.0/24"
    proto: udp
    action: drop
"#;
        assert!(Config::parse_yaml_str(cidr_proto).is_err());
    }

    #[test]
    fn test_proto_to_str() {
        assert_eq!(proto_to_str(6), "tcp");
        assert_eq!(proto_to_str(17), "udp");
        assert_eq!(proto_to_str(58), "icmpv6");
        assert_eq!(proto_to_str(0), "0");
    }

    fn write_temp_file(content: &[u8], name: &str) -> String {
        let path = std::env::temp_dir().join(format!("{}_{}", name, std::process::id()));
        let path_str = path.to_str().unwrap().to_string();
        std::fs::write(&path_str, content).unwrap();
        path_str
    }

    #[test]
    fn test_config_load_valid_yaml() {
        let yaml = r#"
rules:
  - ip: 192.168.1.1
    port: 80
    proto: tcp
    action: drop
remote_log: "http://10.0.0.1:8080"
blocked_countries: ["RU", "CN"]
"#;
        let path = write_temp_file(yaml.as_bytes(), "test_valid_yaml.yaml");
        let config = Config::load(&path).unwrap();
        assert_eq!(config.rules.len(), 1);
        assert_eq!(
            config.rules[0].ip,
            "192.168.1.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(config.remote_log.unwrap(), "http://10.0.0.1:8080");
        assert_eq!(config.blocked_countries.len(), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_config_load_invalid_yaml() {
        let yaml = r#"
rules:
  - ip: "not an ip"
"#;
        let path = write_temp_file(yaml.as_bytes(), "test_invalid_yaml.yaml");
        let res = Config::load(&path);
        assert!(res.is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_aegis_config_valid_toml() {
        let toml = r#"
interface = "eth1"

[modules]
port_scan = false

[logging]
level = "debug"
"#;
        let path = write_temp_file(toml.as_bytes(), "test_valid_toml.toml");
        let config = AegisConfig::load(Some(&path)).unwrap();
        assert_eq!(config.interface, "eth1");
        assert!(!config.modules.port_scan);
        assert_eq!(config.logging.level, "debug");
        assert!(config.modules.rate_limit); // default
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_aegis_config_missing_file() {
        let config = AegisConfig::load(Some("/tmp/definitely_does_not_exist_config.toml")).unwrap();
        assert_eq!(config.interface, "eth0"); // default
    }

    #[test]
    fn test_config_size_limit() {
        let large_content = vec![b' '; (MAX_CONFIG_SIZE + 10) as usize];
        let path = write_temp_file(&large_content, "test_large.yaml");

        let res = Config::load(&path);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("too large"));

        let aegis_res = AegisConfig::load(Some(&path));
        assert!(aegis_res.is_err());
        assert!(aegis_res.unwrap_err().to_string().contains("too large"));

        let strict_res = AegisConfig::load_strict(Some(&path));
        assert!(strict_res.is_err());
        assert!(strict_res.unwrap_err().to_string().contains("too large"));

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_load_startup_rules_config_missing_returns_empty_and_broken_errors() {
        let missing = "/tmp/aegis_definitely_missing_rules_t06.yaml";
        let empty = load_startup_rules_config(missing).unwrap();
        assert!(empty.rules.is_empty());

        let broken = write_temp_file(b"rules: [unclosed\n", "test_t06_broken_yaml.yaml");
        let broken_res = load_startup_rules_config(&broken);
        let _ = std::fs::remove_file(&broken);
        assert!(broken_res.is_err());

        let unknown = write_temp_file(
            b"rules: []\nunknown_field: 123\n",
            "test_t06_unknown_yaml.yaml",
        );
        let unknown_res = load_startup_rules_config(&unknown);
        let _ = std::fs::remove_file(&unknown);
        assert!(unknown_res.is_err());
    }

    #[test]
    fn test_aegis_config_rejects_broken_and_unknown_fields() {
        let broken = write_temp_file(b"[modules\nport_scan = nope", "test_t06_broken_toml.toml");
        assert!(AegisConfig::load(Some(&broken)).is_err());
        assert!(AegisConfig::load_strict(Some(&broken)).is_err());
        let _ = std::fs::remove_file(&broken);

        let unknown_top = write_temp_file(
            b"interface = \"eth0\"\nbogus_key = true\n",
            "test_t06_unknown_top.toml",
        );
        assert!(AegisConfig::load(Some(&unknown_top)).is_err());
        assert!(AegisConfig::load_strict(Some(&unknown_top)).is_err());
        let _ = std::fs::remove_file(&unknown_top);

        let unknown_nested = write_temp_file(
            b"[modules]\nport_scn = false\n",
            "test_t06_unknown_nested.toml",
        );
        assert!(AegisConfig::load(Some(&unknown_nested)).is_err());
        assert!(AegisConfig::load_strict(Some(&unknown_nested)).is_err());
        let _ = std::fs::remove_file(&unknown_nested);
    }

    #[test]
    fn test_deploy_shipped_configs_parse_with_deny_unknown_fields() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let yaml_path = root.join("deploy/config.yaml");
        let toml_path = root.join("deploy/config.toml");
        assert!(Config::load(yaml_path.to_str().unwrap()).is_ok());
        assert!(AegisConfig::load_strict(Some(toml_path.to_str().unwrap())).is_ok());
    }

    #[test]
    fn test_removed_dead_sections_rejected_by_deny_unknown_fields() {
        for snippet in [
            "[dpi]\nenabled = true\n",
            "[fleet]\nenabled = true\n",
            "[pcap]\nenabled = true\n",
            "[modules]\nconn_track = true\n",
        ] {
            assert!(
                toml::from_str::<AegisConfig>(snippet).is_err(),
                "expected dead config snippet to be rejected: {snippet:?}"
            );
        }
    }

    #[test]
    fn test_autoban_disabled_by_default() {
        assert!(!AutoBanConfig::default().enabled);
    }

    #[test]
    fn test_feeds_config_default_enabled_and_refresh_interval() {
        let cfg = FeedsConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.refresh_interval_secs, 3600);
    }

    #[test]
    fn test_packet_policy_config_defaults_overrides_and_deny_unknown_fields() {
        let defaults = PacketPolicyConfig::default();
        assert!(!defaults.drop_fragments);
        assert!(!defaults.drop_ipv4_options);
        assert!(defaults.drop_unknown_ipv6_next_header);

        let override_path = write_temp_file(
            b"[policy]\ndrop_fragments = true\ndrop_ipv4_options = true\ndrop_unknown_ipv6_next_header = false\n",
            "test_t08_policy_override.toml",
        );
        let loaded = AegisConfig::load_strict(Some(&override_path)).unwrap();
        let _ = std::fs::remove_file(&override_path);
        assert!(loaded.policy.drop_fragments);
        assert!(loaded.policy.drop_ipv4_options);
        assert!(!loaded.policy.drop_unknown_ipv6_next_header);

        let bad_path = write_temp_file(
            b"[policy]\ndrop_fragmets = true\n",
            "test_t08_policy_unknown_field.toml",
        );
        assert!(AegisConfig::load(Some(&bad_path)).is_err());
        assert!(AegisConfig::load_strict(Some(&bad_path)).is_err());
        let _ = std::fs::remove_file(&bad_path);
    }

    #[test]
    fn test_write_atomic_secure_sets_0600() {
        let path =
            std::env::temp_dir().join(format!("test_secure_save_{}.toml", std::process::id()));
        let path_str = path.to_str().unwrap();
        let cfg = AegisConfig::default();
        cfg.save(Some(path_str)).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = AegisConfig::load_strict(Some(path_str)).unwrap();
        assert_eq!(loaded.interface, "eth0");
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_config_save_preserves_existing_0640_mode() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "test_yaml_save_preserve_mode_{}.yaml",
            std::process::id()
        ));
        let path_str = path.to_str().unwrap();
        std::fs::write(&path, "rules: []\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        Config::default().save(path_str).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        std::fs::remove_file(path).unwrap();
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn test_release_gates_lab_yaml_parses_strictly() {
        let script = std::fs::read_to_string("../scripts/release-gates.sh")
            .expect("read scripts/release-gates.sh");
        let marker = "cat >\"$lab_dir/aegis.yaml\" <<'EOF'\n";
        let start = script
            .find(marker)
            .expect("write_lab_rule_config heredoc start")
            + marker.len();
        let rest = &script[start..];
        let end = rest
            .find("\nEOF\n")
            .expect("write_lab_rule_config heredoc end");
        let yaml = &rest[..end];
        let cfg = Config::parse_yaml_str(yaml)
            .expect("write_lab_rule_config YAML must pass strict parser");
        assert_eq!(cfg.rules.len(), 4);
        assert_eq!(cfg.egress_rules.len(), 2);
        assert_eq!(cfg.egress_cidrs.len(), 2);

        let toml_marker = "cat >\"$lab_dir/config.toml\" <<'EOF'\n";
        let toml_start = script
            .find(toml_marker)
            .expect("write_lab_rule_config config.toml heredoc start")
            + toml_marker.len();
        let toml_rest = &script[toml_start..];
        let toml_end = toml_rest
            .find("\nEOF\n")
            .expect("write_lab_rule_config config.toml heredoc end");
        let sys_cfg: AegisConfig = toml::from_str(&toml_rest[..toml_end])
            .expect("write_lab_rule_config config.toml must pass strict parser");
        assert!(
            !sys_cfg.feeds.enabled,
            "lab replay config must disable external threat feeds"
        );
    }
}

#[cfg(all(test, unix))]
mod permission_regressions {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// The installer creates config.toml as root:aegis 0640 and the daemon runs as `aegis`.
    /// A rewrite (`allow add`) must not lock the daemon out.
    #[test]
    fn save_keeps_group_and_mode() {
        let path = std::env::temp_dir().join(format!("aegis-perm-{}.toml", std::process::id()));
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        // Changing the group needs root; skipped silently otherwise.
        let _ = std::os::unix::fs::chown(&path, None, Some(65534));
        let before = std::fs::metadata(&path).unwrap();
        AegisConfig::default().save(path.to_str()).unwrap();
        let after = std::fs::metadata(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            (after.gid(), after.mode() & 0o777),
            (before.gid(), before.mode() & 0o777),
            "(gid, mode) changed on save"
        );
    }
}
