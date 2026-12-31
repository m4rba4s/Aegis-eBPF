use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};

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

/// Atomically write config contents with owner-only permissions (0600 on Unix).
fn write_atomic_secure(path: &str, content: &[u8]) -> Result<()> {
    let tmp_path = format!("{}.tmp.{}", path, std::process::id());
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub proto: String, // "tcp", "udp", "icmp" or numeric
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
            parse_proto_strict(&rule.proto).with_context(|| format!("rules[{idx}].proto"))?;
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

/// Parsed IPv4 blocklist rule with strict port and protocol normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedFlowRule {
    pub ip: Ipv4Addr,
    pub dst_port: u16,
    pub proto: u8,
}

impl ParsedFlowRule {
    pub fn to_flow_key(&self) -> aegis_common::FlowKey {
        aegis_common::FlowKey {
            src_ip: u32::from(self.ip).to_be(),
            dst_port: self.dst_port,
            proto: self.proto,
            _pad: 0,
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

/// Parse an IPv4 rule triple `(ip, optional port, optional proto)` strictly.
pub fn parse_flow_rule_parts(
    ip_str: &str,
    port_str: Option<&str>,
    proto_str: Option<&str>,
) -> Result<ParsedFlowRule> {
    let ip: Ipv4Addr = ip_str
        .trim()
        .parse()
        .with_context(|| format!("invalid IPv4 address '{ip_str}'"))?;
    let dst_port = match port_str {
        Some(s) => parse_port_strict(s)?,
        None => 0,
    };
    let proto = match proto_str {
        Some(s) => parse_proto_strict(s)?,
        None => 0,
    };
    Ok(ParsedFlowRule {
        ip,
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
    pub dpi: DpiModuleConfig,
    pub fleet: FleetControllerConfig,
    pub pcap: PcapConfig,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesConfig {
    pub port_scan: bool,
    pub rate_limit: bool,
    pub threat_feeds: bool,
    pub conn_track: bool,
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
            dpi: DpiModuleConfig::default(),
            fleet: FleetControllerConfig::default(),
            pcap: PcapConfig::default(),
        }
    }
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            port_scan: true,
            rate_limit: true,
            threat_feeds: true,
            conn_track: true,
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

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PcapConfig {
    pub enabled: bool,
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

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DpiModuleConfig {
    pub enabled: bool,
    pub auto_block_threshold: u8,
    #[serde(default = "default_yara_rules_path")]
    pub rules_path: String,
}

fn default_yara_rules_path() -> String {
    "/etc/aegis/rules".to_string()
}

impl Default for DpiModuleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_block_threshold: 80,
            rules_path: default_yara_rules_path(),
        }
    }
}

impl AegisConfig {
    /// Load TOML system config strictly (R2/T06).
    ///
    /// Missing file returns `Ok(Self::default())`; any read, size, parse, or
    /// unknown-field error returns `Err` instead of silently substituting defaults.
    pub fn load(path: Option<&str>) -> anyhow::Result<Self> {
        let config_path = path.unwrap_or(DEFAULT_SYSTEM_CONFIG);

        match File::open(config_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("Failed to open TOML config: {config_path}")),
            Ok(file) => {
                let content = read_bounded_file(file, config_path, MAX_CONFIG_SIZE)?;
                let cfg = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML config: {config_path}"))?;
                log::info!("System config loaded: {}", config_path);
                Ok(cfg)
            }
        }
    }

    pub fn save(&self, path: Option<&str>) -> anyhow::Result<()> {
        let config_path = path.unwrap_or(DEFAULT_SYSTEM_CONFIG);
        let content = toml::to_string_pretty(self)?;
        write_atomic_secure(config_path, content.as_bytes())
    }

    pub fn load_strict(path: Option<&str>) -> anyhow::Result<Self> {
        let config_path = path.unwrap_or(DEFAULT_SYSTEM_CONFIG);
        let content = read_bounded(config_path, MAX_CONFIG_SIZE)?;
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

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FleetControllerConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub token: String,
}

impl Default for FleetControllerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:50051".to_string(),
            token: String::new(),
        }
    }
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
    fn test_default_fleet_token_is_empty() {
        assert!(FleetControllerConfig::default().token.is_empty());
    }

    #[test]
    fn test_autoban_disabled_by_default() {
        assert!(!AutoBanConfig::default().enabled);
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
}
