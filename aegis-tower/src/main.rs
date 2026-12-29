use clap::Parser;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tonic::{transport::Server, Request, Response, Status};
use tracing::{info, warn};

pub mod fleet {
    tonic::include_proto!("aegis.fleet");
}

use fleet::fleet_control_server::{FleetControl, FleetControlServer};
use fleet::{Ack, BlockRule, EventMsg, EventSeverity, NodeInfo};

/// Maximum connected nodes tracked in memory
const MAX_NODES: usize = 10_000;

/// Maximum active fleet rules retained for replay to newly connecting agents
const MAX_ACTIVE_RULES: usize = 4096;

/// Aegis Tower: gRPC Central Fleet Controller
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Bind address (default: 127.0.0.1:50051; plaintext gRPC should sit behind a TLS/mTLS proxy or tunnel)
    #[arg(short, long, default_value = "127.0.0.1:50051")]
    bind: String,

    /// Static Bearer token for Agent auth. Required via --token or AEGIS_TOWER_TOKEN.
    #[arg(short, long, env = "AEGIS_TOWER_TOKEN")]
    token: String,

    /// Explicitly allow binding plaintext gRPC to a non-loopback address.
    #[arg(long, default_value_t = false)]
    allow_insecure_bind: bool,
}

fn constant_time_eq(provided: &[u8], expected: &[u8]) -> bool {
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Validate that a fleet auto-ban IP is a public routable IP address.
/// Prevents a compromised/buggy agent from blackholing loopback, RFC1918, gateways, or multicast.
fn validate_ban_ip(ip_str: &str) -> Result<IpAddr, &'static str> {
    let ip: IpAddr = ip_str.trim().parse().map_err(|_| "invalid IP address")?;
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_private()
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
            {
                return Err("refusing protected/reserved IPv4 address for fleet ban");
            }
            Ok(ip)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_link_local
                || is_ula
            {
                return Err("refusing protected/reserved IPv6 address for fleet ban");
            }
            Ok(ip)
        }
    }
}

struct NodeSessionGuard<S> {
    inner: S,
    nodes: Arc<Mutex<HashMap<String, NodeInfo>>>,
    node_id: String,
}

impl<S: tokio_stream::Stream + Unpin> tokio_stream::Stream for NodeSessionGuard<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl<S> Drop for NodeSessionGuard<S> {
    fn drop(&mut self) {
        let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        nodes.remove(&self.node_id);
        info!(node_id = %self.node_id, "Agent disconnected and removed from catalog");
    }
}

#[derive(Clone)]
struct TowerState {
    // Channel for broadcasting BlockRules to all connected Agents
    tx: broadcast::Sender<BlockRule>,
    // Connected nodes catalog (in-memory, cleaned on disconnect)
    nodes: Arc<Mutex<HashMap<String, NodeInfo>>>,
    // Bounded active rules ring for replay to newly subscribing agents
    active_rules: Arc<Mutex<VecDeque<BlockRule>>>,
    // Global token auth
    auth_token: String,
}

impl TowerState {
    fn new(auth_token: String) -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            tx,
            nodes: Arc::new(Mutex::new(HashMap::new())),
            active_rules: Arc::new(Mutex::new(VecDeque::with_capacity(256))),
            auth_token,
        }
    }

    fn check_auth<T>(&self, req: &Request<T>) -> bool {
        let Some(token) = req
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
        else {
            warn!("Unauthorized gRPC connection attempt");
            return false;
        };

        let expected = format!("Bearer {}", self.auth_token);
        if constant_time_eq(token.as_bytes(), expected.as_bytes()) {
            true
        } else {
            warn!("Unauthorized gRPC connection attempt");
            false
        }
    }

    fn record_rule(&self, rule: &BlockRule) {
        let mut rules = self.active_rules.lock().unwrap_or_else(|e| e.into_inner());
        rules.retain(|existing| existing.ip != rule.ip);
        if rules.len() >= MAX_ACTIVE_RULES {
            rules.pop_front();
        }
        rules.push_back(rule.clone());
    }
}

#[tonic::async_trait]
impl FleetControl for TowerState {
    type SubscribeBlocklistStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<BlockRule, Status>> + Send + 'static>>;

    async fn subscribe_blocklist(
        &self,
        request: Request<NodeInfo>,
    ) -> Result<Response<Self::SubscribeBlocklistStream>, Status> {
        if !self.check_auth(&request) {
            return Err(Status::unauthenticated("Invalid or missing Bearer token"));
        }

        let node_info = request.into_inner();
        let client_id = node_info.node_id.clone();

        // Register node with capacity limit
        {
            let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
            if !nodes.contains_key(&client_id) && nodes.len() >= MAX_NODES {
                return Err(Status::resource_exhausted(
                    "Maximum connected nodes reached",
                ));
            }
            nodes.insert(client_id.clone(), node_info.clone());
        }

        info!(
            node_id = %client_id,
            hostname = %node_info.hostname,
            "Agent connected to Fleet stream"
        );

        let rx = self.tx.subscribe();
        let snapshot: Vec<Result<BlockRule, Status>> = {
            let rules = self.active_rules.lock().unwrap_or_else(|e| e.into_inner());
            rules.iter().cloned().map(Ok).collect()
        };

        let log_client_id = client_id.clone();
        let live_stream = BroadcastStream::new(rx).filter_map(move |res| match res {
            Ok(rule) => Some(Ok(rule)),
            Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
                warn!(node_id = %log_client_id, lagged = n, "Agent is lagging behind stream");
                None
            }
        });

        let combined = tokio_stream::iter(snapshot).chain(live_stream);
        let guarded = NodeSessionGuard {
            inner: combined,
            nodes: self.nodes.clone(),
            node_id: client_id,
        };

        Ok(Response::new(
            Box::pin(guarded) as Self::SubscribeBlocklistStream
        ))
    }

    async fn report_event(&self, request: Request<EventMsg>) -> Result<Response<Ack>, Status> {
        if !self.check_auth(&request) {
            return Err(Status::unauthenticated("Invalid or missing Bearer token"));
        }

        let event = request.into_inner();

        info!(
            node_id = %event.node_id,
            type_ = %event.event_type,
            src = %event.src_ip,
            severity = ?EventSeverity::from_i32(event.severity).unwrap_or(EventSeverity::Info),
            "Received Agent Event: {}", event.message
        );

        // --- CENTRAL THREAT INTELLIGENCE LOGIC ---
        // Validate IP strictly before broadcasting a fleet-wide block rule.
        if event.severity == EventSeverity::Critical as i32 {
            let validated_ip = validate_ban_ip(&event.src_ip).map_err(|reason| {
                warn!(
                    node_id = %event.node_id,
                    src_ip = %event.src_ip,
                    reason = reason,
                    "Rejected unsafe fleet ban request"
                );
                Status::invalid_argument(reason)
            })?;

            let rule = BlockRule {
                ip: validated_ip.to_string(),
                duration_secs: 0, // Permanent fleet block
                reason: format!(
                    "Tower Auto-Ban (Detected by {}, type: {})",
                    event.node_id, event.event_type
                ),
                source_node: event.node_id.clone(),
            };

            info!(
                ip = %rule.ip,
                reason = %rule.reason,
                "🚨 Critical Event -> Broadcasting BlockRule to Fleet!"
            );

            self.record_rule(&rule);
            if let Err(e) = self.tx.send(rule) {
                warn!("Fleet broadcast failed (no connected agents?): {}", e);
            }
        }

        Ok(Response::new(Ack { success: true }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let token = args.token.trim();
    if token.is_empty() || token == "secret-tower-token-auth" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "AEGIS_TOWER_TOKEN/--token must be set to a non-default secret",
        )
        .into());
    }

    let addr: SocketAddr = args.bind.parse()?;
    if !addr.ip().is_loopback() && !args.allow_insecure_bind {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing to bind plaintext gRPC to a non-loopback address without --allow-insecure-bind. \
             Bind to 127.0.0.1 behind a TLS/mTLS proxy or WireGuard tunnel.",
        )
        .into());
    }
    if !addr.ip().is_loopback() {
        warn!(%addr, "Binding plaintext gRPC on non-loopback address (--allow-insecure-bind)");
    }

    info!(
        "🏰 Starting Aegis Tower (gRPC Fleet Controller) on {}",
        addr
    );
    info!("Auth token configuration loaded.");

    let state = TowerState::new(token.to_string());

    Server::builder()
        .add_service(FleetControlServer::new(state))
        .serve(addr)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, validate_ban_ip};

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"Bearer abc", b"Bearer abc"));
        assert!(!constant_time_eq(b"Bearer abc", b"Bearer abd"));
        assert!(!constant_time_eq(b"Bearer ab", b"Bearer abc"));
    }

    #[test]
    fn test_validate_ban_ip() {
        assert!(validate_ban_ip("0.0.0.0").is_err());
        assert!(validate_ban_ip("127.0.0.1").is_err());
        assert!(validate_ban_ip("10.0.0.1").is_err());
        assert!(validate_ban_ip("192.168.1.1").is_err());
        assert!(validate_ban_ip("172.16.0.1").is_err());
        assert!(validate_ban_ip("169.254.1.1").is_err());
        assert!(validate_ban_ip("224.0.0.1").is_err());
        assert!(validate_ban_ip("100.64.0.1").is_err());
        assert!(validate_ban_ip("::1").is_err());
        assert!(validate_ban_ip("fe80::1").is_err());
        assert!(validate_ban_ip("fc00::1").is_err());
        assert!(validate_ban_ip("203.0.113.5").is_ok());
        assert!(validate_ban_ip("2001:db8::5").is_ok());
    }
}
