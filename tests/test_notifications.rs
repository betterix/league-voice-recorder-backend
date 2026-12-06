use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use league_voice_recorder_backend::config::Config;
use league_voice_recorder_backend::db::models::RecordingMetadataResponse;
use league_voice_recorder_backend::notifications::DiscordNotifier;

fn test_config_with_webhook(url: Option<String>, events: &str) -> Config {
    let temp = tempfile::tempdir().unwrap();
    Config {
        domain_name: "voice.example.com".to_string(),
        port: 8443,
        environment: "test".to_string(),
        storage_dir: temp.path().join("recordings"),
        db_dir: temp.path().join("db"),
        upload_key: "test-upload-key-secure-random-123456".to_string(),
        pull_key: "test-pull-key-secure-random-654321".to_string(),
        admin_key: Some("test-admin-key-secure-random-999999".to_string()),
        ssl_cert: temp.path().join("cert.pem"),
        ssl_key: temp.path().join("key.pem"),
        dev_self_signed_cert: true,
        max_upload_mb: 10,
        rate_limit_per_minute: 1000,
        upload_rate_limit_per_minute: 50,
        auth_failure_limit_per_minute: 5,
        auth_block_duration_minutes: 5,
        scanner_block_enabled: true,
        scanner_block_duration_minutes: 60,
        scanner_failure_threshold: 5,
        scanner_failure_window_seconds: 60.0,
        datacenter_block_enabled: true,
        web_enabled: true,
        web_allowed_ips: "127.0.0.1".to_string(),
        web_allowed_countries: String::new(),
        web_username: "admin".to_string(),
        web_password: "test-web-password-12345".to_string(),
        discord_webhook_url: url,
        discord_notify_events: events.to_string(),
    }
}

#[tokio::test]
async fn test_discord_webhook_upload_and_filtering() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = Arc::clone(&received_bodies);

    let server_handle = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                if let Ok(n) = socket.read(&mut buf).await {
                    let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some((_, body)) = req_str.split_once("\r\n\r\n") {
                        bodies_clone.lock().await.push(body.to_string());
                    }
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            }
        }
    });

    let cfg = test_config_with_webhook(
        Some(format!("http://{addr}/api/webhooks/123/abc")),
        "upload,security",
    );
    let notifier = DiscordNotifier::from_config(&cfg);

    let meta = RecordingMetadataResponse {
        game_id: "8018190134".to_string(),
        filename: "8018190134.mp3".to_string(),
        file_size: 2_097_152,
        duration: 125.0,
        bitrate: 128000,
        sample_rate: 44100,
        upload_timestamp: "2026-12-04T09:00:00Z".to_string(),
        team_tag: Some("T1".to_string()),
        notes: Some("Game 1 vs GenG".to_string()),
        match_date: Some("2026-12-04".to_string()),
        sha256: "abc123".to_string(),
        pov_count: 0,
        povs: None,
    };

    // Trigger upload (enabled), delete (disabled), and security (enabled)
    notifier.notify_upload(&meta, "API");
    notifier.notify_delete("8018190134", "API");
    notifier.notify_security_ban("203.0.113.77", "Malicious scanner probe (GET /.env)");

    tokio::time::timeout(std::time::Duration::from_secs(3), server_handle)
        .await
        .expect("Timed out waiting for webhook requests")
        .unwrap();

    let bodies = received_bodies.lock().await;
    assert_eq!(bodies.len(), 2);
    assert!(
        bodies
            .iter()
            .any(|b| b.contains("8018190134") && b.contains("T1"))
    );
    assert!(
        bodies
            .iter()
            .any(|b| b.contains("203.0.113.77") && b.contains("Security Ban"))
    );
}

#[test]
fn test_discord_webhook_production_validation() {
    let mut cfg = test_config_with_webhook(
        Some("http://insecure.example.com/hook".to_string()),
        "upload",
    );
    cfg.upload_key = "a_very_secure_random_upload_token_32_chars_minimum".to_string();
    cfg.pull_key = "a_very_secure_random_pull_token_32_chars_minimum_ok".to_string();
    cfg.admin_key = None;
    cfg.web_password = "a_very_secure_web_pass_16_chars".to_string();
    assert!(cfg.validate_production().is_err());

    cfg.discord_webhook_url = Some("https://discord.com/api/webhooks/123456789/abcdef".to_string());
    assert!(cfg.validate_production().is_ok());
}
