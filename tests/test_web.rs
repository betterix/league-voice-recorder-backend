mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;

use common::{
    TEST_UPLOAD_KEY, TEST_WEB_PASS, TEST_WEB_USER, TestApp, build_multipart,
    generate_valid_mp3_bytes,
};

fn basic_auth_header(user: &str, pass: &str) -> String {
    let combined = format!("{user}:{pass}");
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, combined);
    format!("Basic {encoded}")
}

#[tokio::test]
async fn test_web_ip_cloaking_and_basic_auth() {
    let app = TestApp::new().await;
    let unauthorized_ip = "198.51.100.99";
    let allowed_ip = "203.0.113.10";

    // 1. Unauthorized IP -> 404 Cloaked
    let req = Request::builder()
        .uri("/web")
        .header("X-Real-IP", unauthorized_ip)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 2. Allowed IP without Basic Auth -> 401 Unauthorized
    let req = Request::builder()
        .uri("/web")
        .header("X-Real-IP", allowed_ip)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 3. Allowed IP with invalid Basic Auth -> 401 Unauthorized
    let req = Request::builder()
        .uri("/web")
        .header("X-Real-IP", allowed_ip)
        .header(
            "Authorization",
            basic_auth_header("admin", "wrong-password"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Allowed IP with valid Basic Auth -> 200 OK HTML
    let req = Request::builder()
        .uri("/web")
        .header("X-Real-IP", allowed_ip)
        .header(
            "Authorization",
            basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body_str = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_str.contains("League Voice Recorder"));
    assert!(body_str.contains(allowed_ip));
    assert!(body_str.contains(TEST_WEB_USER));
}

#[tokio::test]
async fn test_web_api_endpoints() {
    let app = TestApp::new().await;
    let auth = basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS);

    // 1. Get recordings JSON
    let req = Request::builder()
        .uri("/web/api/recordings")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 0);

    // 2. Manual ban IP
    let req = Request::builder()
        .method("POST")
        .uri("/web/api/security/block/198.51.100.55")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Verify blocked IPs list contains the IP
    let req = Request::builder()
        .uri("/web/api/security/blocked-ips")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert!(json["blocked_ips"]["198.51.100.55"].is_object());

    // 4. Unblock the IP
    let req = Request::builder()
        .method("POST")
        .uri("/web/api/security/unblock/198.51.100.55")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_web_patch_recording_metadata() {
    let app = TestApp::new().await;
    let auth = basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS);
    let mp3_bytes = generate_valid_mp3_bytes(10);
    let (body_bytes, content_type) = build_multipart(&[
        ("file", Some("scrim.mp3"), &mp3_bytes),
        ("team_tag", None, b"T1"),
        ("notes", None, b"Initial"),
    ]);

    // Upload recording via API
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recordings/8018190555")
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", &content_type)
        .body(Body::from(body_bytes))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::CREATED);

    let patch_payload = serde_json::json!({
        "team_tag": "G2",
        "notes": "Edited from web dashboard",
        "match_date": "2026-12-04"
    })
    .to_string();

    // 1. Unauthorized IP -> 404 Cloaked
    let req = Request::builder()
        .method("PATCH")
        .uri("/web/recordings/8018190555")
        .header("X-Real-IP", "198.51.100.99")
        .header("Content-Type", "application/json")
        .body(Body::from(patch_payload.clone()))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::NOT_FOUND);

    // 2. Allowed IP without Basic Auth -> 401
    let req = Request::builder()
        .method("PATCH")
        .uri("/web/recordings/8018190555")
        .header("Content-Type", "application/json")
        .body(Body::from(patch_payload.clone()))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid Basic Auth PATCH -> 200 OK
    let req = Request::builder()
        .method("PATCH")
        .uri("/web/recordings/8018190555")
        .header("Authorization", &auth)
        .header("Content-Type", "application/json")
        .body(Body::from(patch_payload))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["team_tag"], "G2");
    assert_eq!(json["notes"], "Edited from web dashboard");
    assert_eq!(json["match_date"], "2026-12-04");

    // 4. Verify /web/api/recordings returns updated metadata
    let req = Request::builder()
        .uri("/web/api/recordings")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let list_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list_json["items"][0]["team_tag"], "G2");
    assert_eq!(list_json["items"][0]["notes"], "Edited from web dashboard");
}

#[tokio::test]
async fn test_web_multi_user_management_and_rbac() {
    let app = TestApp::new().await;
    let admin_auth = basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS);

    // 1. Admin creates a viewer user
    let req = Request::builder()
        .method("POST")
        .uri("/web/api/users")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &admin_auth)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"username":"coach1","password":"coach-secure-pass-123","role":"viewer"}"#,
        ))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created_json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(created_json["password"], "coach-secure-pass-123");

    // 2. Viewer can access /pov (and /pov HTML does not expose IP or X-API-Key box)
    let viewer_auth = basic_auth_header("coach1", "coach-secure-pass-123");
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("203.0.113.10"));
    assert!(!html.contains("apiKeyInput"));

    // 3. Viewer cannot delete recordings or create/list users (403 Forbidden)
    let req = Request::builder()
        .method("DELETE")
        .uri("/web/recordings/8018190555")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::FORBIDDEN);

    let req = Request::builder()
        .uri("/web/api/users")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::FORBIDDEN);

    // 4. Admin resets viewer password -> new password works and is visible in /web/api/users
    let req = Request::builder()
        .method("PATCH")
        .uri("/web/api/users/coach1/password")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &admin_auth)
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"password":"new-reset-pass-456"}"#))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::OK);

    let reset_viewer_auth = basic_auth_header("coach1", "new-reset-pass-456");
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &reset_viewer_auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::OK);

    // 5. Admin deletes viewer user -> viewer auth fails with 401
    let req = Request::builder()
        .method("DELETE")
        .uri("/web/api/users/coach1")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &admin_auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::OK);

    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_web_country_geolocation_restriction() {
    let mut cfg = (*TestApp::new().await.state.config).clone();
    // /web stays strictly IP-whitelisted, while /pov uses geolocation (HU only)
    cfg.web_allowed_ips = "203.0.113.10".to_string();
    cfg.web_allowed_countries = "HU".to_string();

    let db = league_voice_recorder_backend::db::init_db(&cfg.db_dir.join("geo.db"))
        .await
        .unwrap();
    let ip_intel = league_voice_recorder_backend::bot_shield::IPIntelService::new();
    ip_intel.insert_cached_country("198.51.100.50", "Hungary (HU)");
    ip_intel.insert_cached_country("198.51.100.51", "Germany (DE)");

    let state = league_voice_recorder_backend::AppState {
        config: std::sync::Arc::new(cfg),
        db,
        rate_limiter: league_voice_recorder_backend::security::InMemoryRateLimiter::new(),
        ip_intel,
        discord: league_voice_recorder_backend::notifications::DiscordNotifier::from_config(
            &TestApp::new().await.state.config,
        ),
    };
    let router = league_voice_recorder_backend::create_app(state);
    let auth = basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS);

    // Hungary IP on /pov -> 200 OK (even though not in WEB_ALLOWED_IPS)
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "198.51.100.50")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(router.clone(), req)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Hungary IP on /web -> still cloaked 404 because /web enforces WEB_ALLOWED_IPS
    let req = Request::builder()
        .uri("/web")
        .header("X-Real-IP", "198.51.100.50")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(router.clone(), req)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Non-matching country IP on /pov -> cloaked 404 Not Found
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "198.51.100.51")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // When WEB_ALLOWED_COUNTRIES is empty/unset, /pov allows any country (while /web remains IP-whitelisted)
    let mut open_cfg = (*TestApp::new().await.state.config).clone();
    open_cfg.web_allowed_ips = "203.0.113.10".to_string();
    open_cfg.web_allowed_countries = String::new();
    let open_db = league_voice_recorder_backend::db::init_db(&open_cfg.db_dir.join("open_geo.db"))
        .await
        .unwrap();
    let open_state = league_voice_recorder_backend::AppState {
        config: std::sync::Arc::new(open_cfg),
        db: open_db,
        rate_limiter: league_voice_recorder_backend::security::InMemoryRateLimiter::new(),
        ip_intel: league_voice_recorder_backend::bot_shield::IPIntelService::new(),
        discord: league_voice_recorder_backend::notifications::DiscordNotifier::from_config(
            &TestApp::new().await.state.config,
        ),
    };
    let open_router = league_voice_recorder_backend::create_app(open_state);
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "198.51.100.51")
        .header("Authorization", &auth)
        .body(Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(open_router, req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_coach_role_notes_editor_rbac() {
    let app = TestApp::new().await;
    let admin_auth = basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS);

    // Upload a match MP3 so game_id exists
    let mp3 = generate_valid_mp3_bytes(20);
    let (body, ct) = build_multipart(&[("file", Some("match.mp3"), &mp3)]);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recordings/8018190777")
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", ct)
        .body(Body::from(body))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::CREATED);

    // Create a coach user and a viewer user
    for (u, role) in [("headcoach", "coach"), ("player1", "viewer")] {
        let req = Request::builder()
            .method("POST")
            .uri("/web/api/users")
            .header("X-Real-IP", "203.0.113.10")
            .header("Authorization", &admin_auth)
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"username":"{u}","password":"secure-pass-123","role":"{role}"}}"#
            )))
            .unwrap();
        assert_eq!(app.request(req).await.status(), StatusCode::CREATED);
    }

    let coach_auth = basic_auth_header("headcoach", "secure-pass-123");
    let viewer_auth = basic_auth_header("player1", "secure-pass-123");

    // Viewer CANNOT save coach notes (403 Forbidden)
    let req = Request::builder()
        .method("PUT")
        .uri("/pov/api/notes/8018190777")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"notes":"[01:20] Nice freeze"}"#))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::FORBIDDEN);

    // Coach CAN save notes (200 OK)
    let req = Request::builder()
        .method("PUT")
        .uri("/pov/api/notes/8018190777")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &coach_auth)
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"notes":"[04:12] Reset before dragon"}"#))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Viewer sees the saved notes in /pov/api/matches
    let req = Request::builder()
        .uri("/pov/api/matches")
        .header("X-Real-IP", "203.0.113.10")
        .header("Authorization", &viewer_auth)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let matches: Vec<Value> =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(matches[0]["coach_notes"], "[04:12] Reset before dragon");
    assert_eq!(matches[0]["coach_notes_updated_by"], "headcoach");
}
