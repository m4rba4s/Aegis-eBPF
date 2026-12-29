//! Alert Webhook Dispatcher for Aegis eBPF Firewall
//!
//! Sends security alerts to external services:
//!   - Slack (incoming webhook)
//!   - PagerDuty (Events API v2)
//!   - Generic HTTP POST (SIEM/ELK/Splunk HEC)
//!
//! Non-blocking: all webhook calls are fire-and-forget tokio tasks.

use crate::config::WebhooksConfig;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};
use tracing::{info, warn};

/// Global rate limiters for webhooks (prevent flood during attacks)
static LAST_ALERT: AtomicU64 = AtomicU64::new(0);
static LAST_CRITICAL_ALERT: AtomicU64 = AtomicU64::new(0);
const ALERT_COOLDOWN_SECS: u64 = 5;
const CRITICAL_COOLDOWN_SECS: u64 = 1;

static HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

fn try_acquire_cooldown(counter: &AtomicU64, now: u64, cooldown_secs: u64) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current != 0 && now < current.saturating_add(cooldown_secs) {
            return false;
        }
        match counter.compare_exchange_weak(current, now, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

fn is_allowed_webhook_url(url: &str) -> bool {
    url.starts_with("https://")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || url.starts_with("http://[::1]")
}

/// Severity levels for alert filtering
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::High,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// An alert event to dispatch
#[derive(Debug, Clone)]
pub struct Alert {
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub source_ip: String,
    pub details: String,
}

/// Dispatch an alert to all configured webhooks.
/// Non-blocking — spawns tokio tasks for each webhook.
pub fn dispatch(config: &WebhooksConfig, alert: Alert) {
    if !config.enabled {
        return;
    }

    let min_severity = Severity::from_str(&config.min_severity);
    if alert.severity < min_severity {
        return;
    }

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let allowed = if alert.severity == Severity::Critical {
        try_acquire_cooldown(&LAST_CRITICAL_ALERT, now, CRITICAL_COOLDOWN_SECS)
    } else {
        try_acquire_cooldown(&LAST_ALERT, now, ALERT_COOLDOWN_SECS)
    };
    if !allowed {
        return;
    }

    // Slack
    if !config.slack_url.is_empty() {
        if is_allowed_webhook_url(&config.slack_url) {
            let url = config.slack_url.clone();
            let alert = alert.clone();
            tokio::spawn(async move {
                send_slack(&url, &alert).await;
            });
        } else {
            warn!(url = %config.slack_url, "Refusing insecure Slack webhook URL");
        }
    }

    // PagerDuty
    if !config.pagerduty_key.is_empty() {
        let key = config.pagerduty_key.clone();
        let alert = alert.clone();
        tokio::spawn(async move {
            send_pagerduty(&key, &alert).await;
        });
    }

    // Generic HTTP POST
    if !config.generic_url.is_empty() {
        if is_allowed_webhook_url(&config.generic_url) {
            let url = config.generic_url.clone();
            let alert = alert.clone();
            tokio::spawn(async move {
                send_generic(&url, &alert).await;
            });
        } else {
            warn!(url = %config.generic_url, "Refusing insecure generic webhook URL");
        }
    }
}

// ── Slack ────────────────────────────────────────────────────────────

async fn send_slack(url: &str, alert: &Alert) {
    let emoji = match alert.severity {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        Severity::Low => "🔵",
    };

    let text = format!(
        "{} *Aegis Alert [{}]*\n*{}*\n{}\nSource: `{}`\n{}",
        emoji,
        alert.severity.as_str().to_uppercase(),
        alert.title,
        alert.message,
        alert.source_ip,
        alert.details,
    );
    let payload = serde_json::json!({ "text": text });

    match HTTP_CLIENT.post(url).json(&payload).send().await {
        Ok(r) => info!(status = %r.status(), "Slack webhook sent"),
        Err(e) => warn!(error = %e, "Slack webhook failed"),
    }
}

// ── PagerDuty Events API v2 ─────────────────────────────────────────

async fn send_pagerduty(routing_key: &str, alert: &Alert) {
    let pd_severity = match alert.severity {
        Severity::Critical => "critical",
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "info",
    };

    let payload = serde_json::json!({
        "routing_key": routing_key,
        "event_action": "trigger",
        "payload": {
            "summary": alert.title,
            "severity": pd_severity,
            "source": "aegis-ebpf",
            "component": "firewall",
            "custom_details": {
                "message": alert.message,
                "source_ip": alert.source_ip,
                "details": alert.details
            }
        }
    })
    .to_string();

    match HTTP_CLIENT
        .post("https://events.pagerduty.com/v2/enqueue")
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .await
    {
        Ok(r) => info!(status = %r.status(), "PagerDuty event sent"),
        Err(e) => warn!(error = %e, "PagerDuty webhook failed"),
    }
}

// ── Generic HTTP POST (Splunk HEC / ELK / custom SIEM) ──────────────

async fn send_generic(url: &str, alert: &Alert) {
    let payload = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "severity": alert.severity.as_str(),
        "title": alert.title,
        "message": alert.message,
        "source_ip": alert.source_ip,
        "details": alert.details,
        "product": "aegis-ebpf"
    })
    .to_string();

    match HTTP_CLIENT
        .post(url)
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .await
    {
        Ok(r) => info!(status = %r.status(), "Generic webhook sent"),
        Err(e) => warn!(error = %e, "Generic webhook failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webhook_url_validation() {
        assert!(is_allowed_webhook_url(
            "https://hooks.slack.com/services/T/B/X"
        ));
        assert!(is_allowed_webhook_url("http://127.0.0.1:8080/hook"));
        assert!(is_allowed_webhook_url("http://localhost:9000/hook"));
        assert!(!is_allowed_webhook_url("http://example.com/hook"));
        assert!(!is_allowed_webhook_url("ftp://example.com/hook"));
    }

    #[test]
    fn test_cooldown_cas() {
        let ctr = AtomicU64::new(0);
        assert!(try_acquire_cooldown(&ctr, 100, 5));
        assert!(!try_acquire_cooldown(&ctr, 103, 5));
        assert!(try_acquire_cooldown(&ctr, 105, 5));
    }
}
