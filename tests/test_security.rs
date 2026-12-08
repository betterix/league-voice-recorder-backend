mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};

use common::{TEST_UPLOAD_KEY, TestApp};

#[tokio::test]
async fn test_scanner_probe_instant_ban() {
    let app = TestApp::new().await;
    let untrusted_ip = "198.51.100.42";

    // Request to /.env from untrusted IP
    let req = Request::builder()
        .uri("/.env")
        .header("X-Real-IP", untrusted_ip)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // IP is now permanently banned: subsequent normal request is blocked with 429
    let req2 = Request::builder()
        .uri("/api/v1/recordings")
        .header("X-Real-IP", untrusted_ip)
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .body(Body::empty())
        .unwrap();
    let resp2 = app.request(req2).await;
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_suspicious_http_method_blocked() {
    let app = TestApp::new().await;
    let untrusted_ip = "198.51.100.43";

    let req = Request::builder()
        .method("PROPFIND")
        .uri("/")
        .header("X-Real-IP", untrusted_ip)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_brute_force_auth_blocking() {
    let app = TestApp::new().await;
    let attack_ip = "198.51.100.77";

    // First 2 failed auth attempts -> 401
    for _ in 0..2 {
        let req = Request::builder()
            .uri("/api/v1/health")
            .header("X-Real-IP", attack_ip)
            .header("X-API-Key", "wrong-password")
            .body(Body::empty())
            .unwrap();
        let resp = app.request(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 3rd failed attempt (3x 401 within 10m) triggers 1d ban
    let req = Request::builder()
        .uri("/api/v1/health")
        .header("X-Real-IP", attack_ip)
        .header("X-API-Key", "wrong-password")
        .body(Body::empty())
        .unwrap();
    let resp3 = app.request(req).await;
    assert_eq!(resp3.status(), StatusCode::UNAUTHORIZED);

    // Subsequent request is blocked with 429 and Retry-After (~86400s)
    let req_blocked = Request::builder()
        .uri("/api/v1/health")
        .header("X-Real-IP", attack_ip)
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .body(Body::empty())
        .unwrap();
    let resp_blocked = app.request(req_blocked).await;
    assert_eq!(resp_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = resp_blocked
        .headers()
        .get(header::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after > 86000);
}

#[tokio::test]
async fn test_three_forbidden_triggers_one_day_ban() {
    let app = TestApp::new().await;
    let ip = "198.51.100.88";

    // PULL_KEY hitting DELETE returns 403 Forbidden; 3rd triggers 1d ban
    for _ in 0..3 {
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/recordings/999999999")
            .header("X-Real-IP", ip)
            .header("X-API-Key", common::TEST_PULL_KEY)
            .body(Body::empty())
            .unwrap();
        let resp = app.request(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    let req_blocked = Request::builder()
        .uri("/api/v1/health")
        .header("X-Real-IP", ip)
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .body(Body::empty())
        .unwrap();
    let resp_blocked = app.request(req_blocked).await;
    assert_eq!(resp_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
}
