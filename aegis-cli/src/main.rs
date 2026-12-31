use aegis_cli::{
    cef_export, command_handler, compat, config, conntrack_gc, dpi, event_loop, feeds,
    fleet_client, geo, hot_reload, loader, map_manager, metrics, pcap, privilege, stats_history,
    tui, AllowAction, DEFAULT_TC_PATH, DEFAULT_XDP_PATH,
};
use aya::maps::HashMap;
use aya::programs::tc::SchedClassifierLinkId;
use aya::programs::xdp::XdpLinkId;
use aya::programs::{tc, SchedClassifier, TcAttachType, Xdp, XdpFlags};
use aya::Ebpf;
use clap::{CommandFactory, Parser, Subcommand};
use std::collections::VecDeque;
use std::convert::TryInto;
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
    /// Network interface to attach to
    #[clap(short, long, default_value = "lo")]
    iface: String,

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
    /// Save current blocklist
    Save {
        #[clap(short, long, default_value = "aegis.yaml")]
        file: String,
    },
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
    Update,
    /// List configured feeds
    List,
    /// Show feed statistics
    Stats,
    /// Load feeds into eBPF blocklist (requires sudo)
    Load,
}

fn detach_loaded_programs(
    bpf: &mut Ebpf,
    xdp_link_id: &mut Option<XdpLinkId>,
    tc_bpf: &mut Option<Ebpf>,
    tc_link_id: &mut Option<SchedClassifierLinkId>,
) {
    if let Some(link_id) = tc_link_id.take() {
        if let Some(tc) = tc_bpf.as_mut() {
            if let Some(program) = tc.program_mut("tc_egress") {
                let classifier: Result<&mut SchedClassifier, _> = program.try_into();
                if let Ok(classifier) = classifier {
                    if let Err(e) = classifier.detach(link_id) {
                        tracing::warn!(error = %e, "failed to detach TC egress link");
                    }
                }
            }
        }
    }

    if let Some(link_id) = xdp_link_id.take() {
        if let Some(program) = bpf.program_mut("xdp_firewall") {
            let xdp: Result<&mut Xdp, _> = program.try_into();
            if let Ok(xdp) = xdp {
                if let Err(e) = xdp.detach(link_id) {
                    tracing::warn!(error = %e, "failed to detach XDP link");
                }
            }
        }
    }
}

fn cleanup_owned_pin_state(pin_root: &std::path::Path, iface: &str) {
    // Shutdown cleanup is scoped to the same instance identity we attached.
    if let Err(e) = map_manager::cleanup_instance_pin_dir(pin_root, iface) {
        tracing::warn!(error = %e, "failed to clean owned bpffs state");
    }
}

fn required_tc_error(iface: &str, operation: &str, error: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "TC egress is required by default; {operation} failed on interface '{iface}': {error}. \
         Use --no-tc only as an explicit ingress-only waiver."
    )
}

fn is_existing_clsact_error(error: &str) -> bool {
    error.to_ascii_lowercase().contains("exists")
}

fn attach_tc_required(
    iface: &str,
    tc_path: &str,
    pin_root: &std::path::Path,
) -> Result<(Ebpf, SchedClassifierLinkId), anyhow::Error> {
    let pin_root_str = pin_root.to_string_lossy();
    let mut tc = loader::load_tc_program(tc_path, &pin_root_str)
        .map_err(|e| required_tc_error(iface, "TC object load", e))?;

    if let Err(e) = tc::qdisc_add_clsact(iface) {
        let err_text = e.to_string();
        if !is_existing_clsact_error(&err_text) {
            return Err(required_tc_error(iface, "TC clsact qdisc setup", err_text));
        }
    }

    let link_id = {
        let program = tc
            .program_mut("tc_egress")
            .ok_or_else(|| required_tc_error(iface, "TC program lookup", "tc_egress not found"))?;
        let tc_prog: &mut SchedClassifier = program
            .try_into()
            .map_err(|e| required_tc_error(iface, "TC program type conversion", e))?;
        tc_prog
            .load()
            .map_err(|e| required_tc_error(iface, "TC program load", e))?;
        tc_prog
            .attach(iface, TcAttachType::Egress)
            .map_err(|e| required_tc_error(iface, "TC egress attach", e))?
    };

    Ok((tc, link_id))
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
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

    // Validate interface name (IFNAMSIZ = 16, including null terminator → max 15 chars)
    if opt.iface.len() > 15
        || opt.iface.is_empty()
        || !opt
            .iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        eprintln!(
            "❌ Invalid interface name: '{}' (max 15 chars, alphanumeric/-/_ only)",
            opt.iface
        );
        std::process::exit(1);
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

    // Load rule config (YAML — blocklist rules)
    let config_path = "aegis.yaml";
    let cfg = config::load_startup_rules_config(config_path)?;

    // Load system config (TOML — /etc/aegis/config.toml)
    let sys_cfg = config::AegisConfig::load(None)?;
    std::env::set_var(
        map_manager::INSTANCE_ENV,
        map_manager::instance_id_for_interface(&opt.iface),
    );
    let pin_root = map_manager::ensure_instance_pin_dir(&opt.iface)?;

    // Handle Allow command early (no eBPF needed)
    if let Commands::Allow { action } = &opt.command {
        command_handler::handle_allow_command(action)?;
        return Ok(());
    }

    // Handle Status command early (needs pinned maps)
    if let Commands::Status = &opt.command {
        command_handler::handle_status_command()?;
        return Ok(());
    }

    // Handle Feeds command early (no eBPF needed)
    if let Commands::Feeds { action } = &opt.command {
        match action {
            FeedsAction::Update => {
                println!("🔄 Updating threat feeds...\n");
                let configs = feeds::FeedConfig::from_config(&cfg);
                let mut total_ips = 0usize;

                for config in configs.iter().filter(|c| c.enabled) {
                    print!("  {} ... ", config.name);
                    std::io::Write::flush(&mut std::io::stdout()).ok();
                    match feeds::download_feed(config, sys_cfg.feeds.max_download_bytes).await {
                        Ok((result, raw)) => {
                            if let Err(e) = feeds::save_to_cache(&config.name, &raw) {
                                println!("(cache warning: {}) ", e);
                            }
                            println!("✅ {} CIDR entries", result.entry_count());
                            total_ips += result.entry_count();
                        }
                        Err(e) => {
                            println!("❌ {}", e);
                        }
                    }
                }
                println!("\n📊 Total: {} IPs loaded", total_ips);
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
            FeedsAction::Load => {
                println!("🔄 Loading threat feeds into active pinned eBPF blocklists...\n");

                let configs = feeds::FeedConfig::from_config(&cfg);
                let count = map_manager::run_feeds_load_command(
                    &opt.ebpf_path,
                    &configs,
                    sys_cfg.feeds.max_download_bytes,
                )
                .await?;
                println!("✅ Loaded {} CIDR entries into pinned blocklists", count);
            }
        }
        return Ok(());
    }

    // Validate interface link type strictly from /sys/class/net/<if>/type
    // before loading or attaching any eBPF program (T05).
    if matches!(
        opt.command,
        Commands::Load | Commands::Tui | Commands::Daemon
    ) {
        let link_mode = map_manager::detect_interface_mode(&opt.iface)?;
        tracing::info!(
            iface = %opt.iface,
            mode = ?link_mode,
            "detected interface link mode from /sys/class/net"
        );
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
            let mut xdp_link_id = {
                let program: &mut Xdp = bpf.program_mut("xdp_firewall").unwrap().try_into()?;
                program.load()?;

                // XDP attach with automatic fallback: Driver Mode -> SKB Mode
                let link_id = match program.attach(&opt.iface, XdpFlags::default()) {
                    Ok(id) => {
                        tracing::info!(iface = %opt.iface, link_id = ?id, mode = "driver", "XDP attached");
                        id
                    }
                    Err(driver_err) => {
                        // Driver mode failed (common for virtual/wireless interfaces)
                        // Fallback to SKB (generic) mode
                        tracing::info!(iface = %opt.iface, "driver mode unavailable, falling back to SKB");
                        match program.attach(&opt.iface, XdpFlags::SKB_MODE) {
                            Ok(id) => {
                                tracing::info!(iface = %opt.iface, link_id = ?id, mode = "skb", "XDP attached");
                                id
                            }
                            Err(skb_err) => {
                                tracing::error!(iface = %opt.iface, driver_err = %driver_err, skb_err = %skb_err, "XDP attach failed on both modes");
                                return Err(skb_err.into());
                            }
                        }
                    }
                };
                Some(link_id)
            };

            // Pin maps for external tools (status, allow CLI)
            // Clean stale maps only for this owned instance path.
            if let Err(e) = map_manager::verify_instance_marker(&pin_root, &opt.iface) {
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
                "CONN_TRACK",
                "CONN_TRACK_IPV6",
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

            // --- TC EGRESS PROGRAM ---
            let mut tc_bpf: Option<Ebpf> = None;
            let mut tc_link_id: Option<SchedClassifierLinkId> = None;
            let mut egress_policy = map_manager::EgressPolicyHandles::default();
            if !opt.no_tc {
                match attach_tc_required(&opt.iface, &opt.tc_path, &pin_root) {
                    Ok((tc, link_id)) => {
                        tracing::info!(iface = %opt.iface, "TC egress attached");
                        tc_link_id = Some(link_id);
                        tc_bpf = Some(tc);
                        if let Some(tc) = tc_bpf.as_mut() {
                            for mark in [
                                "EGRESS_BLOCKLIST",
                                "EGRESS_BLOCKLIST_IPV6",
                                "EGRESS_CIDR_BLOCKLIST",
                                "EGRESS_CIDR_BLOCKLIST_IPV6",
                            ] {
                                if let Some(map) = tc.map_mut(mark) {
                                    let path = pin_root.join(mark);
                                    let _ = std::fs::remove_file(&path);
                                    if let Err(e) = map.pin(&path) {
                                        tracing::warn!(map = mark, error = %e, "failed to pin TC egress map");
                                    }
                                }
                            }
                            match map_manager::setup_egress_blocklists(tc, &cfg) {
                                Ok(handles) => egress_policy = handles,
                                Err(e) => {
                                    tracing::error!(
                                        error = %e,
                                        "TC egress policy load failed; detaching programs before exit"
                                    );
                                    detach_loaded_programs(
                                        &mut bpf,
                                        &mut xdp_link_id,
                                        &mut tc_bpf,
                                        &mut tc_link_id,
                                    );
                                    return Err(e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            "required TC egress setup failed; detaching XDP before exit"
                        );
                        detach_loaded_programs(
                            &mut bpf,
                            &mut xdp_link_id,
                            &mut tc_bpf,
                            &mut tc_link_id,
                        );
                        return Err(e);
                    }
                }
            } else {
                tracing::warn!("TC egress program disabled by explicit --no-tc waiver");
            }

            // Populate XDP policy maps through the shared library path.
            let policy = map_manager::populate_xdp_policy(&mut bpf, &opt.iface, &cfg, &sys_cfg)?;
            let blocklist_arc = policy.blocklist;
            let blocklist_v6_arc = policy.blocklist_v6;
            let config_arc = policy.config;
            let allowlist_arc = policy.allowlist;
            let cidr_arc = policy.cidr_blocklist;
            let cidr_v6_arc = policy.cidr_blocklist_v6;
            let egress_cidr_v4_arc = egress_policy.cidr_v4;
            let egress_cidr_v6_arc = egress_policy.cidr_v6;

            // Load threat feeds when requested explicitly or enabled in config.toml (T07).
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

            // Take pre-opened conntrack handles from TC before privdrop
            let conntrack_v4_arc = tc_bpf.as_mut().and_then(|tc| {
                tc.take_map("CONN_TRACK")
                    .and_then(|m| {
                        HashMap::<_, aegis_common::ConnTrackKey, aegis_common::ConnTrackState>::try_from(m)
                            .ok()
                    })
                    .map(|m| Arc::new(Mutex::new(m)))
            });
            let conntrack_v6_arc = tc_bpf.as_mut().and_then(|tc| {
                tc.take_map("CONN_TRACK_IPV6")
                    .and_then(|m| {
                        HashMap::<
                            _,
                            aegis_common::ConnTrackKeyIpv6,
                            aegis_common::ConnTrackState,
                        >::try_from(m)
                            .ok()
                    })
                    .map(|m| Arc::new(Mutex::new(m)))
            });

            // Take ownership of STATS for health metrics
            let stats_map = bpf.take_map("STATS").expect("STATS map not found");
            let stats: aya::maps::PerCpuArray<_, aegis_common::Stats> =
                aya::maps::PerCpuArray::try_from(stats_map)?;
            let stats_arc = Arc::new(Mutex::new(stats));

            // Initialize GeoIP database once and load API token before privdrop
            let geo_db = geo::GeoLookup::open().map(Arc::new);
            let api_token = map_manager::load_api_token();

            // Create pre-opened handles for metrics/API/reputation server (must be before privdrop)
            let shared_handles = Arc::new(map_manager::SharedHandles {
                stats: stats_arc.clone(),
                blocklist: blocklist_arc.clone(),
                blocklist_v6: blocklist_v6_arc.clone(),
                config: config_arc.clone(),
                allowlist: allowlist_arc.clone(),
                cidr_blocklist: cidr_arc.clone(),
                cidr_blocklist_v6: cidr_v6_arc.clone(),
                conntrack_v4: conntrack_v4_arc.clone(),
                conntrack_v6: conntrack_v6_arc.clone(),
                geo_db: geo_db.clone(),
                api_token,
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
                    pcap_on: sys_cfg.pcap.enabled,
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
                    pcap_on: sys_cfg.pcap.enabled,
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
                println!("\n🔌 Detaching programs from {}...", opt.iface);
                detach_loaded_programs(&mut bpf, &mut xdp_link_id, &mut tc_bpf, &mut tc_link_id);
                cleanup_owned_pin_state(&pin_root, &opt.iface);
                drop(tc_bpf); // TC first
                drop(bpf); // Then XDP
                println!("✅ Programs detached. Exiting Aegis...");
                return Ok(());
            } else if let Commands::Daemon = opt.command {
                // Daemon mode: no REPL, just run until SIGTERM/SIGINT
                let iface_for_shutdown = opt.iface.clone();

                // Streaming stdout log printer for daemon mode (never stalls after 100 entries)
                if let Some(mut rx) = stdout_rx {
                    tokio::spawn(async move {
                        while let Some(line) = rx.recv().await {
                            println!("{}", line);
                        }
                    });
                }

                tracing::info!(iface = %opt.iface, "daemon mode active, send SIGTERM or SIGINT to stop");

                // Freeze read-only maps (Anti-Tamper Layer 2)
                let stats_pin = pin_root.join("STATS");
                let dpi_pin = pin_root.join("DPI_EVENTS");
                let events_pin = pin_root.join("EVENTS");
                let events_v6_pin = pin_root.join("EVENTS_IPV6");
                privilege::freeze_map(stats_pin.to_string_lossy().as_ref());
                privilege::freeze_map(dpi_pin.to_string_lossy().as_ref());
                privilege::freeze_map(events_pin.to_string_lossy().as_ref());
                privilege::freeze_map(events_v6_pin.to_string_lossy().as_ref());

                // Drop privileges to non-root (Anti-Tamper Layer 1)
                if let Err(e) = privilege::drop_privileges() {
                    tracing::error!("Failed to drop privileges: {}. Running as root is a security risk! Exiting.", e);
                    std::process::exit(1);
                } else {
                    tracing::info!("Privileges dropped successfully.");
                }

                // Initialize CEF/Syslog export (if configured)
                if let Some(ref dest) = sys_cfg.logging.syslog_dest {
                    match cef_export::init_syslog(dest) {
                        Ok(()) => tracing::info!("📡 CEF syslog export active → {}", dest),
                        Err(e) => tracing::warn!(error = %e, "CEF syslog init failed (non-fatal)"),
                    }
                }

                // Initialize PCAP forensics capture (if configured)
                let pcap_enabled = sys_cfg.pcap.enabled;
                if pcap_enabled {
                    match pcap::init_pcap() {
                        Ok(path) => {
                            tracing::info!(path = %path.display(), "📼 PCAP forensic capture active")
                        }
                        Err(e) => tracing::warn!(error = %e, "PCAP init failed (non-fatal)"),
                    }
                }

                match metrics::spawn_metrics_server(None, shared_handles.clone()).await {
                    Ok(addr) => tracing::info!(%addr, "prometheus /metrics endpoint started"),
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to start metrics endpoint (non-fatal)")
                    }
                }

                // Spawn config hot-reload watcher using pre-opened handles
                hot_reload::spawn_config_watcher(
                    "/etc/aegis/config.toml",
                    "/etc/aegis/aegis.yaml",
                    config_arc.clone(),
                    blocklist_arc.clone(),
                    blocklist_v6_arc.clone(),
                    cidr_arc.clone(),
                    cidr_v6_arc.clone(),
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

                // Spawn ConnTrack garbage collector using pre-opened handles
                conntrack_gc::spawn_gc_task(conntrack_v4_arc.clone(), conntrack_v6_arc.clone());

                // Spawn Fleet Controller RPC Client (Aegis Tower Sync)
                let fleet_handle =
                    fleet_client::FleetClient::spawn(sys_cfg.clone(), blocklist_arc.clone());

                // Spawn DPI worker (reads DPI_EVENTS ring buffer)
                let fleet_tx = fleet_handle.map(|h| h.event_tx);
                match dpi::spawn_dpi_worker(&mut bpf, &sys_cfg, fleet_tx, blocklist_arc.clone()) {
                    Ok(()) => tracing::info!("DPI suspect queue worker active (YARA enabled)"),
                    Err(e) => tracing::warn!(error = %e, "DPI worker not started (non-fatal)"),
                }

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
                detach_loaded_programs(&mut bpf, &mut xdp_link_id, &mut tc_bpf, &mut tc_link_id);
                cleanup_owned_pin_state(&pin_root, &opt.iface);
                drop(tc_bpf); // TC first
                drop(bpf); // Then XDP
                tracing::info!("shutdown complete");
                return Ok(());
            } else {
                // For Load command, we also need to poll events.
                // If we didn't run TUI, we still need the event loop.
            }

            // Interactive CLI Mode (REPL) - Runs after TUI or directly
            println!("Attached to {}, waiting for Ctrl-C...", opt.iface);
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
                                let mut cidr_v4 = cidr_arc
                                    .as_ref()
                                    .map(|m| m.lock().unwrap_or_else(|p| p.into_inner()));
                                let mut cidr_v6 = cidr_v6_arc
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
            println!("Detaching programs from {}...", opt.iface);
            detach_loaded_programs(&mut bpf, &mut xdp_link_id, &mut tc_bpf, &mut tc_link_id);
            cleanup_owned_pin_state(&pin_root, &opt.iface);
        }
        Commands::Save { file: _ } => {
            println!("Please use the 'save' command inside the running 'load' session.");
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
            super::required_tc_error("eth0", "TC object load", "missing object").to_string();

        assert!(message.contains("TC egress is required by default"));
        assert!(message.contains("eth0"));
        assert!(message.contains("--no-tc"));
        assert!(message.contains("explicit ingress-only waiver"));
    }

    #[test]
    fn test_existing_clsact_error_detection() {
        assert!(super::is_existing_clsact_error(
            "RTNETLINK answers: File exists"
        ));
        assert!(super::is_existing_clsact_error("already exists"));
        assert!(!super::is_existing_clsact_error("operation not permitted"));
    }
}
