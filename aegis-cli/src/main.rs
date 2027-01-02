use aegis_cli::loader::{ActiveTcLink, ActiveXdpLink};
use aegis_cli::{
    cef_export, command_handler, compat, config, event_loop, feeds, geo, hot_reload, loader,
    map_manager, metrics, privilege, stats_history, tui, AllowAction, DEFAULT_TC_PATH,
    DEFAULT_XDP_PATH,
};
use aya::Ebpf;
use clap::{CommandFactory, Parser, Subcommand};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{self, AsyncBufReadExt};
use tokio::signal;

#[derive(Parser)]
#[clap(
    name = "aegis-cli",
    about = "Aegis eBPF XDP/TC Firewall",
    long_version = const_format::concatcp!(
        env!("CARGO_PKG_VERSION"),
        " (", env!("AEGIS_GIT_HASH"), " ", env!("AEGIS_BUILD_DATE"), ")",
        "\nrustc: ", env!("AEGIS_RUSTC"),
    ),
)]
struct Opt {
    /// Network interface to attach to (defaults to active instance for `status`, else config.toml)
    #[clap(short, long)]
    iface: Option<String>,

    /// Path to XDP eBPF object file (uses embedded if not specified)
    #[clap(long, default_value = DEFAULT_XDP_PATH)]
    ebpf_path: String,

    /// Path to TC eBPF object file (uses embedded if not specified)
    #[clap(long, default_value = DEFAULT_TC_PATH)]
    tc_path: String,

    /// Disable TC egress program
    #[clap(long)]
    no_tc: bool,

    /// Load threat feeds on startup (Spamhaus, AbuseIPDB, Firehol)
    #[clap(long)]
    load_feeds: bool,

    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Load eBPF and enter interactive CLI
    Load,
    /// Interactive TUI dashboard
    Tui,
    /// Headless daemon mode
    Daemon,
    /// Save active blocklist from running daemon's pinned maps to YAML
    Save {
        #[clap(short, long)]
        file: Option<String>,
    },
    /// Detach stale netlink tc_egress filters without removing clsact qdiscs
    CleanupTc,
    /// Show firewall runtime status
    Status,
    /// Restore blocklist from file
    Restore {
        #[clap(short, long, default_value = "aegis.yaml")]
        file: String,
    },
    /// Threat feed management
    Feeds {
        #[clap(subcommand)]
        action: FeedsAction,
    },
    /// Manage Allowlist
    Allow {
        #[clap(subcommand)]
        action: AllowAction,
    },
    /// Generate shell completions
    Completions {
        /// Target shell: bash, zsh, fish, elvish
        #[clap(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Generate man page
    Manpage {
        /// Output directory for man page
        #[clap(default_value = ".")]
        dir: String,
    },
}

#[derive(Subcommand)]
enum FeedsAction {
    /// Update all enabled threat feeds (download only, no sudo required)
    Update {
        /// Accept legitimate >50% feed shrinkage (still rejects empty responses)
        #[clap(long)]
        force: bool,
    },
    /// List configured feeds
    List,
    /// Show feed statistics
    Stats,
    /// Load feeds into eBPF blocklist (requires sudo)
    Load {
        /// Accept legitimate >50% feed shrinkage (still rejects empty responses)
        #[clap(long)]
        force: bool,
    },
}

fn detach_loaded_programs(
    bpf: &mut Ebpf,
    xdp_link: &mut Option<ActiveXdpLink>,
    tc_bpf: &mut Option<Ebpf>,
    tc_link: &mut Option<ActiveTcLink>,
) {
    loader::detach_tc_link(tc_bpf.as_mut(), tc_link);
    loader::detach_xdp_link(bpf, xdp_link);
}

fn cleanup_owned_pin_state(pin_root: &std::path::Path, iface: &str) {
    // Shutdown cleanup is scoped to the same instance identity we attached.
    if let Err(e) = map_manager::cleanup_instance_pin_dir(pin_root, iface) {
        tracing::warn!(error = %e, "failed to clean owned bpffs state");
    }
}

fn validate_iface_name(iface: &str) {
    // Validate interface name (IFNAMSIZ = 16, including null terminator → max 15 chars)
    if iface.len() > 15
        || iface.is_empty()
        || !iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        eprintln!(
            "❌ Invalid interface name: '{}' (max 15 chars, alphanumeric/-/_ only)",
            iface
        );
        std::process::exit(1);
    }
}

fn main() -> Result<(), anyhow::Error> {
    let opt = Opt::parse();

    // Handle Completions and Manpage commands early (MUST be before banner/tracing)
    // to ensure clean machine-readable stdout output.
    match &opt.command {
        Commands::Completions { shell } => {
            let mut cmd = Opt::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(*shell, &mut cmd, name, &mut std::io::stdout());
            return Ok(());
        }
        Commands::Manpage { dir } => {
            let cmd = Opt::command();
            let name = cmd.get_name().to_string();
            let man = clap_mangen::Man::new(cmd);
            let mut buffer: Vec<u8> = Default::default();
            man.render(&mut buffer)?;
            let out_path = std::path::Path::new(dir).join(format!("{}.1", name));
            std::fs::write(&out_path, buffer)?;
            println!("✅ Man page generated at {}", out_path.display());
            return Ok(());
        }
        _ => {}
    }

    // Initialize tracing subscriber (skip in TUI mode — stderr is redirected)
    if !matches!(opt.command, Commands::Tui) {
        use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

        let env_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

        if matches!(opt.command, Commands::Daemon) {
            // Daemon mode: structured JSON output for SIEM/log aggregation
            tracing_subscriber::registry()
                .with(env_filter)
                .with(fmt::layer().json().with_target(true).with_thread_ids(true))
                .init();
        } else {
            // CLI mode: human-readable compact output
            tracing_subscriber::registry()
                .with(env_filter)
                .with(fmt::layer().compact().with_target(false))
                .init();
        }
        // Bridge aya-log (uses `log` crate) into tracing
        let _ = tracing_log::LogTracer::init();
    }

    if let Some(ref iface) = opt.iface {
        validate_iface_name(iface);
    }

    // Banner shown conditionally (not for TUI, Completions, or Manpage)
    if !matches!(
        opt.command,
        Commands::Tui | Commands::Completions { .. } | Commands::Manpage { .. }
    ) {
        println!(
            r#"
    ██████╗ ███████╗ ██████╗ ██╗███████╗
   ██╔═══██╗██╔════╝██╔════╝ ██║██╔════╝
   ████████║█████╗  ██║  ███╗██║███████╗
   ██╔═══██║██╔══╝  ██║   ██║██║╚════██║
   ██║   ██║███████╗╚██████╔╝██║███████║
   ╚═╝   ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝
      eBPF FIREWALL :: SECURITY MATRIX
    "#
        );
    }

    // Bump memlock rlimit
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        tracing::warn!(error = ret, "failed to set memlock limit");
    }

    // Kernel compatibility check (for eBPF commands)
    if matches!(
        opt.command,
        Commands::Load | Commands::Tui | Commands::Daemon
    ) {
        let caps = compat::KernelCaps::detect();
        if !matches!(opt.command, Commands::Tui) {
            caps.print_summary();
        }
        if let Err(e) = caps.validate() {
            eprintln!("\n❌ KERNEL REQUIREMENTS NOT MET:\n{}", e);
            eprintln!(
                "\nAegis requires Linux kernel >= {}.{} with BPF support.",
                compat::MIN_KERNEL_VERSION.0,
                compat::MIN_KERNEL_VERSION.1
            );
            std::process::exit(1);
        }
    }

    // Handle `status` early without forcing a default `lo` interface (T14).
    if let Commands::Status = &opt.command {
        command_handler::handle_status_command(opt.iface.as_deref())?;
        return Ok(());
    }

    // Load rule config (YAML — blocklist rules)
    let config_path = "aegis.yaml";
    let cfg = config::load_startup_rules_config(config_path)?;

    // Load system config (TOML — /etc/aegis/config.toml)
    let sys_cfg = config::AegisConfig::load(None)?;

    let env_instance_set = std::env::var_os(map_manager::INSTANCE_ENV).is_some();
    let iface = if let Some(explicit) = opt.iface.clone() {
        explicit
    } else if matches!(
        opt.command,
        Commands::Feeds {
            action: FeedsAction::Load { .. }
        }
    ) && !env_instance_set
    {
        match map_manager::discover_active_instances()? {
            single if single.len() == 1 => single[0].0.clone(),
            _ => sys_cfg.interface.clone(),
        }
    } else {
        sys_cfg.interface.clone()
    };
    validate_iface_name(&iface);

    std::env::set_var(
        map_manager::INSTANCE_ENV,
        map_manager::instance_id_for_interface(&iface),
    );
    let pin_root = map_manager::instance_pin_dir(&map_manager::instance_id_for_interface(&iface));

    // Handle synchronous commands early (no Tokio runtime created).
    if let Commands::Allow { action } = &opt.command {
        command_handler::handle_allow_command(action)?;
        return Ok(());
    }
    if let Commands::CleanupTc = &opt.command {
        if let Some(target_iface) = opt.iface.as_deref() {
            validate_iface_name(target_iface);
            match loader::detach_stale_tc_program(target_iface) {
                Ok(true) => println!("✅ Detached stale tc_egress filter on '{}'", target_iface),
                Ok(false) => println!("ℹ️  No stale tc_egress filter on '{}'", target_iface),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                    println!("ℹ️  No clsact qdisc on '{}'", target_iface);
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            let results = loader::detach_stale_tc_programs_all_interfaces();
            let mut detached_count = 0usize;
            let mut errors = Vec::new();
            for (name, res) in results {
                match res {
                    Ok(true) => {
                        println!("✅ Detached stale tc_egress filter on '{}'", name);
                        detached_count += 1;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        errors.push(format!("{name}: {err}"));
                    }
                }
            }
            if detached_count == 0 && errors.is_empty() {
                println!("ℹ️  No stale tc_egress filters found");
            }
            if !errors.is_empty() {
                anyhow::bail!(
                    "failed to clean stale tc_egress filters: {}",
                    errors.join("; ")
                );
            }
        }
        return Ok(());
    }
    if let Commands::Save { file } = &opt.command {
        let (target_iface, target_pin_dir) = if opt.iface.is_some() || env_instance_set {
            (iface.clone(), pin_root.clone())
        } else {
            let instances = map_manager::discover_active_instances()?;
            match instances.as_slice() {
                [] => anyhow::bail!("no active Aegis instances found in /sys/fs/bpf/aegis"),
                [(inst_iface, inst_pin_dir)] => (inst_iface.clone(), inst_pin_dir.clone()),
                many => {
                    let names: Vec<&str> = many.iter().map(|(n, _)| n.as_str()).collect();
                    anyhow::bail!(
                        "multiple active Aegis instances found ({}); specify --iface <name>",
                        names.join(", ")
                    );
                }
            }
        };
        let target_file = command_handler::resolve_save_file_path(
            file.as_deref(),
            std::path::Path::new("aegis.yaml").exists(),
            std::path::Path::new("/etc/aegis/aegis.yaml").exists(),
        );
        let saved = map_manager::save_pinned_blocklists_in_dir(&target_pin_dir, &target_file)?;
        println!(
            "✅ Saved {} rules from '{}' to {}",
            saved, target_iface, target_file
        );
        return Ok(());
    }
    if let Commands::Restore { file: _ } = &opt.command {
        println!("Please use the 'restore' command inside the running 'load' session.");
        return Ok(());
    }

    // Validate interface link type strictly from /sys/class/net/<if>/type
    // before dropping privileges or loading any eBPF program (T05).
    if matches!(
        opt.command,
        Commands::Load | Commands::Tui | Commands::Daemon
    ) {
        let link_mode = map_manager::detect_interface_mode(&iface)?;
        tracing::info!(
            iface = %iface,
            mode = ?link_mode,
            "detected interface link mode from /sys/class/net"
        );
    }

    // Pre-open GeoIP DB and API token while still privileged (if applicable).
    let (geo_db, api_token) = if matches!(
        opt.command,
        Commands::Load | Commands::Tui | Commands::Daemon
    ) {
        (
            geo::GeoLookup::open().map(Arc::new),
            map_manager::load_api_token(),
        )
    } else {
        (None, None)
    };

    // T12: In Daemon mode, prepare an owned bpffs pin directory and drop privileges
    // STRICTLY WHILE SINGLE-THREADED before constructing the Tokio runtime.
    if matches!(opt.command, Commands::Daemon) {
        if unsafe { libc::geteuid() } == 0 {
            let (uid, gid) = privilege::resolve_service_account();
            privilege::prepare_owned_pin_dir(&pin_root, uid, gid)?;
        } else {
            let _ = map_manager::ensure_instance_pin_dir(&iface)?;
        }
        if let Err(e) = privilege::drop_privileges_single_threaded() {
            tracing::error!(
                error = %e,
                "Failed to drop privileges before creating async runtime. Exiting."
            );
            std::process::exit(1);
        }
    } else {
        let _ = map_manager::ensure_instance_pin_dir(&iface)?;
    }

    // Only now spawn the multi-threaded Tokio runtime — every worker thread inherits
    // identical UID/GID/NoNewPrivs/capability masks from the main thread (T12).
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_async(
        opt,
        cfg,
        sys_cfg,
        iface,
        pin_root,
        geo_db,
        api_token,
        env_instance_set,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_async(
    opt: Opt,
    cfg: config::Config,
    sys_cfg: config::AegisConfig,
    iface: String,
    pin_root: std::path::PathBuf,
    geo_db: geo::SharedGeoLookup,
    api_token: Option<String>,
    env_instance_set: bool,
) -> Result<(), anyhow::Error> {
    // Handle Feeds command early (no eBPF needed)
    if let Commands::Feeds { action } = &opt.command {
        match action {
            FeedsAction::Update { force } => {
                let allow_shrink = *force || feeds::env_allows_feed_shrink();
                println!("🔄 Updating threat feeds...\n");
                let configs = feeds::FeedConfig::from_config(&cfg);
                let mut total_ips = 0usize;
                let mut enabled_count = 0usize;
                let mut succeeded_count = 0usize;

                for config in configs.iter().filter(|c| c.enabled) {
                    enabled_count += 1;
                    print!("  {} ... ", config.name);
                    std::io::Write::flush(&mut std::io::stdout()).ok();
                    let cached_count = feeds::load_from_cache(&config.name)
                        .map(|raw| feeds::parse_result_from_content(config, &raw).entry_count())
                        .filter(|&n| n > 0);
                    match feeds::download_feed(config, sys_cfg.feeds.max_download_bytes).await {
                        Ok((result, raw)) => {
                            if let Err(reason) = feeds::validate_feed_update_with_options(
                                &config.name,
                                result.entry_count(),
                                cached_count,
                                allow_shrink,
                            ) {
                                println!("❌ rejected ({}; cache preserved)", reason);
                                continue;
                            }
                            if let Err(e) = feeds::save_to_cache(&config.name, &raw) {
                                println!("❌ cache write failed ({})", e);
                                continue;
                            }
                            println!("✅ {} CIDR entries", result.entry_count());
                            total_ips += result.entry_count();
                            succeeded_count += 1;
                        }
                        Err(e) => {
                            println!("❌ {}", e);
                        }
                    }
                }
                println!(
                    "\n📊 Total: {} CIDR entries ({}/{} feeds updated)",
                    total_ips, succeeded_count, enabled_count
                );
                if enabled_count > 0 && succeeded_count == 0 {
                    anyhow::bail!(
                        "all {} enabled threat feeds failed to update",
                        enabled_count
                    );
                }
                println!(
                    "ℹ️  Disk cache updated ({}). Run 'aegis-cli feeds load{}' to apply to running daemon maps.",
                    feeds::cache_dir().display(),
                    if *force { " --force" } else { "" }
                );
            }
            FeedsAction::List => {
                println!("📋 Configured Threat Feeds:\n");
                for config in feeds::FeedConfig::from_config(&cfg) {
                    let status = if config.enabled { "✅" } else { "❌" };
                    println!("  {} {} ({:?})", status, config.name, config.category);
                    println!("     URL: {}", config.url);
                    println!(
                        "     Update: every {}h\n",
                        config.update_interval_secs / 3600
                    );
                }
            }
            FeedsAction::Stats => {
                println!("📊 Feed Statistics:\n");
                println!("  Cache dir: {:?}", feeds::cache_dir());
                println!("  (Run 'feeds update' first to load feeds)");
            }
            FeedsAction::Load { force } => {
                let allow_shrink = *force || feeds::env_allows_feed_shrink();
                println!("🔄 Loading threat feeds into active pinned eBPF blocklists...\n");

                let configs = feeds::FeedConfig::from_config(&cfg);
                if opt.iface.is_none() && !env_instance_set {
                    let instances = map_manager::discover_active_instances()?;
                    if !instances.is_empty() {
                        for (inst_iface, inst_pin_dir) in instances {
                            let count = map_manager::run_feeds_load_command_in_dir_with_options(
                                &inst_pin_dir,
                                &configs,
                                sys_cfg.feeds.max_download_bytes,
                                allow_shrink,
                            )
                            .await?;
                            println!(
                                "✅ Loaded {} CIDR entries into pinned blocklists for '{}'",
                                count, inst_iface
                            );
                        }
                        return Ok(());
                    }
                }
                let count = map_manager::run_feeds_load_command_with_options(
                    &opt.ebpf_path,
                    &configs,
                    sys_cfg.feeds.max_download_bytes,
                    allow_shrink,
                )
                .await?;
                println!("✅ Loaded {} CIDR entries into pinned blocklists", count);
            }
        }
        return Ok(());
    }

    // Try embedded bytecode first, fallback to file
    let pin_root_str = pin_root.to_string_lossy().to_string();
    let mut bpf = loader::load_xdp_program(&opt.ebpf_path, &pin_root_str)?;

    // Common setup for Load, Tui, and Daemon
    match opt.command {
        Commands::Manpage { .. } => {
            log::info!("Manpage command not implemented here");
            return Ok(());
        }
        Commands::Load | Commands::Tui | Commands::Daemon => {
            // R6/T11: strictly enforce `load -> populate maps & feeds -> attach`.
            // Step 1: Load and verify XDP bytecode WITHOUT attaching yet.
            loader::load_xdp_only(&mut bpf)?;

            // Verify ownership marker and pin XDP maps under the owned instance directory.
            if let Err(e) = map_manager::verify_instance_marker(&pin_root, &iface) {
                tracing::error!(error = %e, "instance ownership check failed");
                return Err(e);
            }
            let maps_to_pin = [
                "BLOCKLIST",
                "ALLOWLIST",
                "STATS",
                "CONFIG",
                "BLOCKLIST_IPV6",
                "ALLOWLIST_IPV6",
                "CIDR_BLOCKLIST",
                "CIDR_BLOCKLIST_IPV6",
                "MANUAL_CIDR_BLOCKLIST",
                "MANUAL_CIDR_BLOCKLIST_IPV6",
            ];
            for mark in maps_to_pin {
                if let Some(map) = bpf.map_mut(mark) {
                    let path = pin_root.join(mark);
                    let _ = std::fs::remove_file(&path); // Force overwrite
                    if let Err(e) = map.pin(&path) {
                        tracing::warn!(map = mark, error = %e, "failed to pin BPF map");
                    }
                }
            }

            // Step 2: Load TC egress program WITHOUT attaching and populate egress policy.
            let mut tc_bpf: Option<Ebpf> = None;
            let mut tc_link: Option<ActiveTcLink> = None;
            let mut egress_policy = map_manager::EgressPolicyHandles::default();
            if !opt.no_tc {
                let mut tc = loader::load_tc_only(&iface, &opt.tc_path, &pin_root)?;
                for mark in [
                    "EGRESS_BLOCKLIST",
                    "EGRESS_BLOCKLIST_IPV6",
                    "EGRESS_CIDR_BLOCKLIST",
                    "EGRESS_CIDR_BLOCKLIST_IPV6",
                    "EGRESS_MANUAL_CIDR_BLOCKLIST",
                    "EGRESS_MANUAL_CIDR_BLOCKLIST_IPV6",
                ] {
                    if let Some(map) = tc.map_mut(mark) {
                        let path = pin_root.join(mark);
                        let _ = std::fs::remove_file(&path);
                        if let Err(e) = map.pin(&path) {
                            tracing::warn!(map = mark, error = %e, "failed to pin TC egress map");
                        }
                    }
                }
                egress_policy = map_manager::setup_egress_blocklists(&mut tc, &cfg)?;
                tc_bpf = Some(tc);
            } else {
                tracing::warn!("TC egress program disabled by explicit --no-tc waiver");
            }

            // Step 3: Populate XDP policy maps BEFORE attaching either hook (R6).
            let policy = map_manager::populate_xdp_policy(&mut bpf, &iface, &cfg, &sys_cfg)?;
            let blocklist_arc = policy.blocklist;
            let blocklist_v6_arc = policy.blocklist_v6;
            let config_arc = policy.config;
            let allowlist_arc = policy.allowlist;
            let allowlist_v6_arc = policy.allowlist_v6;
            let cidr_arc = policy.cidr_blocklist;
            let cidr_v6_arc = policy.cidr_blocklist_v6;
            let manual_cidr_arc = policy.manual_cidr_blocklist;
            let manual_cidr_v6_arc = policy.manual_cidr_blocklist_v6;
            let egress_v4_arc = egress_policy.exact_v4;
            let egress_v6_arc = egress_policy.exact_v6;
            let egress_cidr_v4_arc = egress_policy.cidr_v4;
            let egress_cidr_v6_arc = egress_policy.cidr_v6;
            let egress_manual_cidr_v4_arc = egress_policy.manual_cidr_v4;
            let egress_manual_cidr_v6_arc = egress_policy.manual_cidr_v6;

            // Step 4: Load threat feeds into ingress & egress CIDR maps BEFORE attach (R6/T11).
            let feeds_active = opt.load_feeds || sys_cfg.feeds.enabled;
            if feeds_active {
                if let Some(ref cidr) = cidr_arc {
                    if let Err(e) = map_manager::load_threat_feeds(
                        cidr,
                        cidr_v6_arc.as_ref(),
                        egress_cidr_v4_arc.as_ref(),
                        egress_cidr_v6_arc.as_ref(),
                        &cfg,
                        sys_cfg.feeds.max_download_bytes,
                    )
                    .await
                    {
                        tracing::warn!("Failed to load threat feeds: {}", e);
                    }
                } else {
                    tracing::warn!("CIDR_BLOCKLIST map not found; skipping threat feed loading");
                }
            }

            // Step 5: Attach TC egress and XDP ingress with pinned BPF links (or atomic
            // `bpf_link_update` when replacing existing links under `<pin_root>/links/`).
            let mut tc_pinned = false;
            if let Some(tc) = tc_bpf.as_mut() {
                let tc_outcome = loader::attach_or_replace_tc_link(tc, &iface, &pin_root)?;
                tc_pinned = matches!(tc_outcome.link, ActiveTcLink::Pinned(_));
                tracing::info!(
                    iface = %iface,
                    mode = tc_outcome.mode,
                    replaced = tc_outcome.replaced_existing,
                    pinned = tc_pinned,
                    link_path = %loader::tc_link_pin_path(&pin_root).display(),
                    "TC egress attached via BPF link"
                );
                tc_link = Some(tc_outcome.link);
            }

            let (mut xdp_link, xdp_pinned) =
                match loader::attach_or_replace_xdp_link(&mut bpf, &iface, &pin_root) {
                    Ok(xdp_outcome) => {
                        let pinned = matches!(xdp_outcome.link, ActiveXdpLink::Pinned(_));
                        tracing::info!(
                            iface = %iface,
                            mode = xdp_outcome.mode,
                            replaced = xdp_outcome.replaced_existing,
                            pinned = pinned,
                            link_path = %loader::xdp_link_pin_path(&pin_root).display(),
                            "XDP attached via BPF link"
                        );
                        (Some(xdp_outcome.link), pinned)
                    }
                    Err(e) => {
                        tracing::error!(
                            iface = %iface,
                            error = %e,
                            "XDP attach failed; detaching TC egress before exit"
                        );
                        loader::detach_tc_link(tc_bpf.as_mut(), &mut tc_link);
                        return Err(e);
                    }
                };
            let xdp_active = Arc::new(std::sync::atomic::AtomicBool::new(xdp_link.is_some()));
            let tc_active = Arc::new(std::sync::atomic::AtomicBool::new(tc_link.is_some()));

            // Take ownership of STATS for health metrics
            let stats_map = bpf.take_map("STATS").expect("STATS map not found");
            let stats: aya::maps::PerCpuArray<_, aegis_common::Stats> =
                aya::maps::PerCpuArray::try_from(stats_map)?;
            let stats_arc = Arc::new(Mutex::new(stats));

            // Shared GeoIP DB and API token were preloaded prior to privdrop.

            // Create pre-opened handles for metrics/API server (must be before privdrop)
            let shared_handles = Arc::new(map_manager::SharedHandles {
                stats: stats_arc.clone(),
                blocklist: blocklist_arc.clone(),
                blocklist_v6: blocklist_v6_arc.clone(),
                config: config_arc.clone(),
                allowlist: allowlist_arc.clone(),
                manual_cidr_blocklist: manual_cidr_arc.clone(),
                manual_cidr_blocklist_v6: manual_cidr_v6_arc.clone(),
                geo_db: geo_db.clone(),
                api_token,
                attach_health: Some(map_manager::AttachHealthProbe::live(
                    iface.clone(),
                    pin_root.clone(),
                    xdp_pinned,
                    !opt.no_tc,
                    tc_pinned,
                    xdp_active.clone(),
                    tc_active.clone(),
                )),
            });

            // Shared Logs (TUI) + streaming stdout channel (Daemon/REPL)
            let logs_arc = Arc::new(Mutex::new(VecDeque::new()));
            let stdout_rx = if !matches!(opt.command, Commands::Tui) {
                let (tx, rx) = tokio::sync::mpsc::channel::<String>(1024);
                let ctx = event_loop::EventLoopContext {
                    logs_arc: logs_arc.clone(),
                    blocklist_arc: blocklist_arc.clone(),
                    remote_log_base: cfg.remote_log.clone(),
                    logging_cfg: sys_cfg.logging.clone(),
                    webhooks_cfg: sys_cfg.webhooks.clone(),
                    autoban_cfg: sys_cfg.autoban.clone(),
                    stdout_tx: Some(tx),
                };
                event_loop::spawn_event_loops(&mut bpf, ctx)?;
                Some(rx)
            } else {
                let ctx = event_loop::EventLoopContext {
                    logs_arc: logs_arc.clone(),
                    blocklist_arc: blocklist_arc.clone(),
                    remote_log_base: cfg.remote_log.clone(),
                    logging_cfg: sys_cfg.logging.clone(),
                    webhooks_cfg: sys_cfg.webhooks.clone(),
                    autoban_cfg: sys_cfg.autoban.clone(),
                    stdout_tx: None,
                };
                event_loop::spawn_event_loops(&mut bpf, ctx)?;
                None
            };

            if let Commands::Tui = opt.command {
                // Run TUI (Blocking)
                // We spawn the event listener in background (already done above via event_futures)
                // But wait, event_futures needs to be polled.
                // In the previous code:
                // TUI mode: spawned a task to poll event_futures.
                // REPL mode: polled event_futures in the select! loop.

                // We need a unified approach.
                // Let's spawn the event poller globally for both modes.
                // But in REPL mode we wanted to print logs?
                // The REPL printer task reads from shared logs.

                // Spawn event poller

                tui::run_tui(
                    blocklist_arc.clone(),
                    blocklist_v6_arc.clone(),
                    logs_arc.clone(),
                    config_arc.clone(),
                    stats_arc.clone(),
                    geo_db.clone(),
                )
                .await?;
                println!("\n🔌 Detaching programs from {}...", iface);
                detach_loaded_programs(&mut bpf, &mut xdp_link, &mut tc_bpf, &mut tc_link);
                xdp_active.store(false, std::sync::atomic::Ordering::Release);
                tc_active.store(false, std::sync::atomic::Ordering::Release);
                cleanup_owned_pin_state(&pin_root, &iface);
                drop(tc_bpf); // TC first
                drop(bpf); // Then XDP
                println!("✅ Programs detached. Exiting Aegis...");
                return Ok(());
            } else if let Commands::Daemon = opt.command {
                // Daemon mode: no REPL, just run until SIGTERM/SIGINT
                let iface_for_shutdown = iface.clone();

                // Streaming stdout log printer for daemon mode (never stalls after 100 entries)
                if let Some(mut rx) = stdout_rx {
                    tokio::spawn(async move {
                        while let Some(line) = rx.recv().await {
                            println!("{}", line);
                        }
                    });
                }

                tracing::info!(iface = %iface, "daemon mode active, send SIGTERM or SIGINT to stop");

                // Freeze read-only maps (Anti-Tamper Layer 2)
                let stats_pin = pin_root.join("STATS");
                let events_pin = pin_root.join("EVENTS");
                let events_v6_pin = pin_root.join("EVENTS_IPV6");
                privilege::freeze_map(stats_pin.to_string_lossy().as_ref());
                privilege::freeze_map(events_pin.to_string_lossy().as_ref());
                privilege::freeze_map(events_v6_pin.to_string_lossy().as_ref());

                // Verify all Tokio worker threads share identical dropped credentials (T12).
                if let Err(e) = privilege::assert_all_threads_identical(std::process::id()) {
                    tracing::error!(error = %e, "Thread credential parity check failed; exiting.");
                    std::process::exit(1);
                }

                // Initialize CEF/Syslog export (if configured)
                if let Some(ref dest) = sys_cfg.logging.syslog_dest {
                    match cef_export::init_syslog(dest) {
                        Ok(()) => tracing::info!("📡 CEF syslog export active → {}", dest),
                        Err(e) => tracing::warn!(error = %e, "CEF syslog init failed (non-fatal)"),
                    }
                }

                match metrics::spawn_metrics_server(None, shared_handles.clone()).await {
                    Ok(addr) => tracing::info!(%addr, "prometheus /metrics endpoint started"),
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to start metrics endpoint (non-fatal)")
                    }
                }

                // Spawn config hot-reload watcher using pre-opened handles and active config paths
                let toml_cfg_path = config::active_system_config_path();
                hot_reload::spawn_config_watcher(
                    &toml_cfg_path,
                    "aegis.yaml",
                    hot_reload::HotReloadHandles {
                        config: config_arc.clone(),
                        allowlist_v4: allowlist_arc.clone(),
                        allowlist_v6: allowlist_v6_arc.clone(),
                        blocklist_v4: blocklist_arc.clone(),
                        blocklist_v6: blocklist_v6_arc.clone(),
                        manual_cidr_v4: manual_cidr_arc.clone(),
                        manual_cidr_v6: manual_cidr_v6_arc.clone(),
                        egress_v4: egress_v4_arc.clone(),
                        egress_v6: egress_v6_arc.clone(),
                        egress_manual_cidr_v4: egress_manual_cidr_v4_arc.clone(),
                        egress_manual_cidr_v6: egress_manual_cidr_v6_arc.clone(),
                    },
                );

                // Spawn periodic threat-feed refresher using pre-opened ingress + egress handles.
                if feeds_active {
                    if let Some(ref cidr) = cidr_arc {
                        map_manager::spawn_feed_refresher(
                            cidr.clone(),
                            cidr_v6_arc.clone(),
                            egress_cidr_v4_arc.clone(),
                            egress_cidr_v6_arc.clone(),
                            cfg.blocked_countries.clone(),
                            sys_cfg.feeds.max_download_bytes,
                            sys_cfg.feeds.refresh_interval_secs,
                        );
                    }
                }

                // Spawn historical stats collector using pre-opened STATS handle
                stats_history::spawn_collector(stats_arc.clone());

                // Handle both SIGTERM (systemd) and SIGINT (Ctrl+C)
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sigterm =
                        signal(SignalKind::terminate()).expect("Failed to create SIGTERM handler");
                    let mut sigint =
                        signal(SignalKind::interrupt()).expect("Failed to create SIGINT handler");

                    tokio::select! {
                        _ = sigterm.recv() => tracing::info!("received SIGTERM"),
                        _ = sigint.recv() => tracing::info!("received SIGINT"),
                    }
                }
                #[cfg(not(unix))]
                {
                    signal::ctrl_c().await?;
                }

                tracing::info!(iface = %iface_for_shutdown, "detaching programs");
                // Cleanup is restricted to the current instance identity.
                detach_loaded_programs(&mut bpf, &mut xdp_link, &mut tc_bpf, &mut tc_link);
                xdp_active.store(false, std::sync::atomic::Ordering::Release);
                tc_active.store(false, std::sync::atomic::Ordering::Release);
                cleanup_owned_pin_state(&pin_root, &iface);
                drop(tc_bpf); // TC first
                drop(bpf); // Then XDP
                tracing::info!("shutdown complete");
                return Ok(());
            } else {
                // For Load command, we also need to poll events.
                // If we didn't run TUI, we still need the event loop.
            }

            // Interactive CLI Mode (REPL) - Runs after TUI or directly
            println!("Attached to {}, waiting for Ctrl-C...", iface);
            println!("Commands:");
            println!("  block <IP> [port] [proto]");
            println!("  unblock <IP> [port] [proto]");
            println!("  save [file] | restore [file] | list");

            let stdin = io::stdin();
            let mut reader = io::BufReader::new(stdin);
            let mut line = String::new();

            // Streaming stdout log printer for REPL mode (never stalls after 100 entries)
            if let Some(mut rx) = stdout_rx {
                tokio::spawn(async move {
                    while let Some(line) = rx.recv().await {
                        println!("{}", line);
                    }
                });
            }

            loop {
                tokio::select! {
                    _ = signal::ctrl_c() => {
                        println!("Exiting...");
                        break;
                    }
                    bytes = reader.read_line(&mut line) => {
                        match bytes {
                            Ok(0) => break, // EOF
                            Ok(_) => {
                                let mut blocklist = blocklist_arc
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                let mut blocklist_v6 = blocklist_v6_arc
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                let mut cidr_v4 = manual_cidr_arc
                                    .as_ref()
                                    .map(|m| m.lock().unwrap_or_else(|p| p.into_inner()));
                                let mut cidr_v6 = manual_cidr_v6_arc
                                    .as_ref()
                                    .map(|m| m.lock().unwrap_or_else(|p| p.into_inner()));
                                let mut maps = command_handler::BlocklistMaps {
                                    v4: &mut blocklist,
                                    v6: Some(&mut blocklist_v6),
                                    cidr_v4: cidr_v4.as_deref_mut(),
                                    cidr_v6: cidr_v6.as_deref_mut(),
                                };
                                if let Err(e) =
                                    command_handler::execute_repl_line_all(&mut maps, &line)
                                {
                                    eprintln!("❌ REPL error: {e}");
                                }
                                line.clear();
                            }
                            Err(e) => println!("Error reading line: {}", e),
                        }
                    }
                }
            }
            println!("Detaching programs from {}...", iface);
            detach_loaded_programs(&mut bpf, &mut xdp_link, &mut tc_bpf, &mut tc_link);
            xdp_active.store(false, std::sync::atomic::Ordering::Release);
            tc_active.store(false, std::sync::atomic::Ordering::Release);
            cleanup_owned_pin_state(&pin_root, &iface);
        }
        Commands::Save { .. } => {
            unreachable!("Save command should be handled before eBPF loading");
        }
        Commands::CleanupTc => {
            unreachable!("CleanupTc command should be handled before eBPF loading");
        }
        Commands::Restore { file: _ } => {
            println!("Please use the 'restore' command inside the running 'load' session.");
        }
        Commands::Feeds { .. } => {
            unreachable!("Feeds command should be handled before eBPF loading");
        }
        Commands::Completions { .. } => {
            unreachable!("Completions command should be handled before eBPF loading");
        }
        Commands::Status | Commands::Allow { .. } => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_required_tc_error_mentions_explicit_waiver() {
        let message =
            aegis_cli::loader::required_tc_error("eth0", "TC object load", "missing object")
                .to_string();

        assert!(message.contains("TC egress is required by default"));
        assert!(message.contains("eth0"));
        assert!(message.contains("--no-tc"));
        assert!(message.contains("explicit ingress-only waiver"));
    }

    #[test]
    fn test_existing_clsact_error_detection() {
        assert!(aegis_cli::loader::is_existing_clsact_error(
            "RTNETLINK answers: File exists"
        ));
        assert!(aegis_cli::loader::is_existing_clsact_error(
            "already exists"
        ));
        assert!(!aegis_cli::loader::is_existing_clsact_error(
            "operation not permitted"
        ));
    }
}
