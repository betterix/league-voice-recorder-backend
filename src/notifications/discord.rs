use std::time::Duration;
use tracing::warn;

use crate::config::Config;
use crate::db::models::RecordingMetadataResponse;

const COLOR_GREEN: u32 = 0x22C55E;
const COLOR_ORANGE: u32 = 0xF97316;
const COLOR_RED: u32 = 0xEF4444;

/// Non-blocking Discord webhook notifier for upload, delete, and security ban events.
#[derive(Debug, Clone)]
pub struct DiscordNotifier {
    webhook_url: Option<String>,
    notify_upload: bool,
    notify_delete: bool,
    notify_security: bool,
    client: reqwest::Client,
}

impl DiscordNotifier {
    pub fn from_config(config: &Config) -> Self {
        let events: Vec<String> = config
            .discord_notify_events
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent(format!(
                "LeagueVoiceRecorder/{} (Webhook Notifier)",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .unwrap_or_default();

        Self {
            webhook_url: config.discord_webhook_url.clone(),
            notify_upload: events.iter().any(|e| e == "upload" || e == "all"),
            notify_delete: events.iter().any(|e| e == "delete" || e == "all"),
            notify_security: events.iter().any(|e| e == "security" || e == "all"),
            client,
        }
    }

    pub fn notify_upload(&self, meta: &RecordingMetadataResponse, source: &str) {
        if !self.notify_upload {
            return;
        }
        let Some(url) = self.webhook_url.clone() else {
            return;
        };

        let mins = (meta.duration / 60.0).floor() as u64;
        let secs = (meta.duration % 60.0).round() as u64;
        let duration_str = format!("{mins}m {secs:02}s");
        let size_mb = format!("{:.2} MB", meta.file_size as f64 / (1024.0 * 1024.0));

        let payload = serde_json::json!({
            "embeds": [{
                "title": "🎙️ New Scrim Recording Uploaded",
                "color": COLOR_GREEN,
                "fields": [
                    { "name": "Game ID", "value": meta.game_id, "inline": true },
                    { "name": "Team Tag", "value": meta.team_tag.as_deref().unwrap_or("—"), "inline": true },
                    { "name": "Duration", "value": duration_str, "inline": true },
                    { "name": "File Size", "value": size_mb, "inline": true },
                    { "name": "Match Date", "value": meta.match_date.as_deref().unwrap_or("—"), "inline": true },
                    { "name": "Source", "value": source, "inline": true },
                    { "name": "Notes", "value": meta.notes.as_deref().unwrap_or("None"), "inline": false }
                ],
                "timestamp": meta.upload_timestamp
            }]
        });

        self.spawn_post(url, payload);
    }

    pub fn notify_delete(&self, game_id: &str, source: &str) {
        if !self.notify_delete {
            return;
        }
        let Some(url) = self.webhook_url.clone() else {
            return;
        };

        let payload = serde_json::json!({
            "embeds": [{
                "title": "🗑️ Recording Deleted",
                "color": COLOR_ORANGE,
                "fields": [
                    { "name": "Game ID", "value": game_id, "inline": true },
                    { "name": "Source", "value": source, "inline": true }
                ],
                "timestamp": crate::db::models::now_iso()
            }]
        });

        self.spawn_post(url, payload);
    }

    pub fn notify_security_ban(&self, ip: &str, reason: &str) {
        if !self.notify_security {
            return;
        }
        let Some(url) = self.webhook_url.clone() else {
            return;
        };

        let payload = serde_json::json!({
            "embeds": [{
                "title": "🚨 Security Ban Triggered",
                "color": COLOR_RED,
                "fields": [
                    { "name": "Banned IP", "value": format!("`{ip}`"), "inline": true },
                    { "name": "Reason", "value": reason, "inline": false }
                ],
                "timestamp": crate::db::models::now_iso()
            }]
        });

        self.spawn_post(url, payload);
    }

    fn spawn_post(&self, url: String, payload: serde_json::Value) {
        let client = self.client.clone();
        tokio::spawn(async move {
            match client.post(&url).json(&payload).send().await {
                Ok(resp) if !resp.status().is_success() => {
                    warn!("Discord webhook returned HTTP {}", resp.status());
                }
                Err(err) => {
                    warn!("Failed to send Discord webhook: {err}");
                }
                _ => {}
            }
        });
    }
}
