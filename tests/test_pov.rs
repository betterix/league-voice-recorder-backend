mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};

use common::{
    TEST_ADMIN_KEY, TEST_PULL_KEY, TEST_UPLOAD_KEY, TEST_WEB_PASS, TEST_WEB_USER, TestApp,
    build_multipart, generate_valid_mp3_bytes,
};

fn basic_auth_header(user: &str, pass: &str) -> String {
    let combined = format!("{user}:{pass}");
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, combined);
    format!("Basic {encoded}")
}

fn generate_mock_mp4_bytes(size: usize) -> Vec<u8> {
    // Minimal ftyp header followed by deterministic payload bytes
    let mut data = vec![
        0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0x00, 0x00, 0x02,
        0x00, b'i', b's', b'o', b'm', b'm', b'p', b'4', b'1',
    ];
    while data.len() < size {
        data.push((data.len() % 251) as u8);
    }
    data.truncate(size);
    data
}

async fn upload_test_mp3(app: &TestApp, game_id: &str) {
    let mp3 = generate_valid_mp3_bytes(30);
    let (body, ct) = build_multipart(&[("file", Some("match.mp3"), &mp3)]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", ct)
        .body(Body::from(body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn test_pov_upload_rbac_validation_and_conflict() {
    let app = TestApp::new().await;
    let game_id = "8018190134";
    let mp3 = generate_valid_mp3_bytes(20);
    let mp4 = generate_mock_mp4_bytes(4096);
    let mp4_sha256 = hex::encode(Sha256::digest(&mp4));

    // 1. PULL key MUST be rejected (403) on MP3 upload
    let (mp3_body, mp3_ct) = build_multipart(&[("file", Some("match.mp3"), &mp3)]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("Content-Type", mp3_ct)
        .body(Body::from(mp3_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. PULL key MUST be rejected (404) on POV upload if matching MP3 does not exist
    let (pov_body, pov_ct) = build_multipart(&[
        ("champion", None, b"Ambessa"),
        ("file", Some("ambessa.mp4"), &mp4),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}/pov"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("Content-Type", pov_ct)
        .body(Body::from(pov_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 3. Upload matching MP3 using UPLOAD_KEY
    upload_test_mp3(&app, game_id).await;

    // 4. Mismatched SHA-256 checksum header -> 400 Bad Request
    let (bad_sha_body, bad_sha_ct) = build_multipart(&[
        ("champion", None, b"Ambessa"),
        ("file", Some("ambessa.mp4"), &mp4),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}/pov"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("X-Checksum-SHA256", "00000000000000000000000000000000")
        .header("Content-Type", bad_sha_ct)
        .body(Body::from(bad_sha_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 5. Empty champion -> 400 Bad Request
    let (empty_champ_body, empty_champ_ct) =
        build_multipart(&[("champion", None, b"   "), ("file", Some("a.mp4"), &mp4)]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}/pov"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("Content-Type", empty_champ_ct)
        .body(Body::from(empty_champ_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 6. PULL key ALLOWED (201 Created) on POV upload once matching MP3 exists
    let (ok_body, ok_ct) = build_multipart(&[
        ("champion", None, b"Ambessa"),
        ("game_id", None, game_id.as_bytes()),
        ("file", Some("ambessa.mp4"), &mp4),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}/pov"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("X-Checksum-SHA256", &mp4_sha256)
        .header("Content-Type", ok_ct)
        .body(Body::from(ok_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json["success"], true);
    assert_eq!(json["game_id"], game_id);
    assert_eq!(json["champion"], "Ambessa");
    assert_eq!(json["filename"], format!("{game_id}_Ambessa.mp4"));
    assert_eq!(json["file_size"], mp4.len() as u64);
    assert_eq!(json["sha256"], mp4_sha256);

    // 7. Duplicate (game_id, champion) -> 409 Conflict
    let (dup_body, dup_ct) = build_multipart(&[
        ("champion", None, b"Ambessa"),
        ("file", Some("ambessa.mp4"), &mp4),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}/pov"))
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", dup_ct)
        .body(Body::from(dup_body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let dup_json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(dup_json["already_exists"], true);
}

#[tokio::test]
async fn test_pov_stream_range_listing_web_player_and_delete() {
    let app = TestApp::new().await;
    let game_id = "8018190199";
    upload_test_mp3(&app, game_id).await;

    let mp4_a = generate_mock_mp4_bytes(4096);
    let mp4_b = generate_mock_mp4_bytes(2048);

    for (champ, bytes) in [("Ambessa", &mp4_a), ("Ahri", &mp4_b)] {
        let (body, ct) = build_multipart(&[
            ("champion", None, champ.as_bytes()),
            ("file", Some("pov.mp4"), bytes),
        ]);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/recordings/{game_id}/pov"))
            .header("X-API-Key", TEST_UPLOAD_KEY)
            .header("Content-Type", ct)
            .body(Body::from(body))
            .unwrap();
        let resp = app.request(req).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // 1. Range stream: 206 Partial Content with Content-Range bytes 0-1023/4096
    let req = Request::builder()
        .uri(format!("/api/v1/recordings/{game_id}/pov/Ambessa/stream"))
        .header("X-API-Key", TEST_PULL_KEY)
        .header("Range", "bytes=0-1023")
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers().get(header::ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(
        resp.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 0-1023/4096"
    );
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "video/mp4"
    );
    let streamed = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(streamed.len(), 1024);
    assert_eq!(&streamed[..], &mp4_a[..1024]);

    // 2. GET /api/v1/recordings/{game_id}/povs returns both POVs
    let req = Request::builder()
        .uri(format!("/api/v1/recordings/{game_id}/povs"))
        .header("X-API-Key", TEST_PULL_KEY)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let povs: Vec<Value> =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(povs.len(), 2);

    // 3. GET /api/v1/recordings/{game_id} includes pov_count = 2 and povs array
    let req = Request::builder()
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_PULL_KEY)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let rec_json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(rec_json["pov_count"], 2);
    assert_eq!(rec_json["povs"].as_array().unwrap().len(), 2);

    // 4. GET /pov returns 200 OK HTML for whitelisted + Basic Auth user
    let req = Request::builder()
        .uri("/pov")
        .header("X-Real-IP", "203.0.113.10")
        .header(
            "Authorization",
            basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS),
        )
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
    assert!(html.contains("POV VOD PLAYER"));

    // 5. DELETE /api/v1/recordings/{game_id}/pov/{champion} is admin-only
    for key in [TEST_PULL_KEY, TEST_UPLOAD_KEY] {
        let req = Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/recordings/{game_id}/pov/Ambessa"))
            .header("X-API-Key", key)
            .body(Body::empty())
            .unwrap();
        let resp = app.request(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/recordings/{game_id}/pov/Ambessa"))
        .header("X-API-Key", TEST_ADMIN_KEY)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. Deleting the parent recording cleans up remaining POVs on disk & DB
    let ahri_path = app
        .state
        .config
        .storage_dir
        .join("povs")
        .join(game_id)
        .join(format!("{game_id}_Ahri.mp4"));
    assert!(ahri_path.exists());

    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_ADMIN_KEY)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!ahri_path.exists());
}

#[tokio::test]
async fn test_match_data_saved_in_game_data_and_cleaned_on_delete() {
    let app = TestApp::new().await;
    let game_id = "8018190222";
    let mp3 = generate_valid_mp3_bytes(20);
    let sample_json = br#"{"gameId":8018190222,"participants":[{"championName":"Ambessa","teamPosition":"TOP"}]}"#;

    let (body, ct) = build_multipart(&[
        ("file", Some("match.mp3"), &mp3),
        ("match_data", Some("match_data.json"), sample_json),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", ct)
        .body(Body::from(body))
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let game_data_path = app
        .state
        .config
        .storage_dir
        .join("game_data")
        .join(format!("{game_id}.json"));
    assert!(game_data_path.exists());
    let saved = std::fs::read(&game_data_path).unwrap();
    assert_eq!(saved, sample_json);

    // Delete recording -> game_data/{game_id}.json is also deleted
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_ADMIN_KEY)
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!game_data_path.exists());
}

#[tokio::test]
async fn test_pov_api_matches_role_slots_and_local_icon_cache() {
    let app = TestApp::new().await;
    let game_id = "8018190333";
    let mp3 = generate_valid_mp3_bytes(20);
    let eog_json = br#"{
        "gameLength": 1820,
        "gameMode": "CLASSIC",
        "queueType": "CUSTOM",
        "teams": [{
            "teamId": 100,
            "players": [
                {"championName": "Kai'Sa", "selectedPosition": "UTILITY", "riotIdGameName": "SupPlayer", "teamId": 100, "isLocalPlayer": false, "stats": {"CHAMPIONS_KILLED": 1, "NUM_DEATHS": 3, "ASSISTS": 15, "WIN": 1}},
                {"championName": "Ambessa", "selectedPosition": "TOP", "riotIdGameName": "TopPlayer", "teamId": 100, "isLocalPlayer": true, "stats": {"CHAMPIONS_KILLED": 5, "NUM_DEATHS": 2, "ASSISTS": 6, "WIN": 1}}
            ]
        }]
    }"#;

    let (body, ct) = build_multipart(&[
        ("file", Some("match.mp3"), &mp3),
        ("match_data", Some("match_data.json"), eog_json),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/recordings/{game_id}"))
        .header("X-API-Key", TEST_UPLOAD_KEY)
        .header("Content-Type", ct)
        .body(Body::from(body))
        .unwrap();
    assert_eq!(app.request(req).await.status(), StatusCode::CREATED);

    // Pre-seed cached local champion icon so test is 100% offline
    let icons_dir = app
        .state
        .config
        .storage_dir
        .join("assets")
        .join("champions");
    std::fs::create_dir_all(&icons_dir).unwrap();
    let fake_png = b"\x89PNG\r\n\x1a\nMOCKPNG";
    std::fs::write(icons_dir.join("Ambessa.png"), fake_png).unwrap();

    let req = Request::builder()
        .uri("/pov/assets/champions/Ambessa.png")
        .header("X-Real-IP", "203.0.113.10")
        .header(
            "Authorization",
            basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );

    let req = Request::builder()
        .uri("/pov/api/matches")
        .header("X-Real-IP", "203.0.113.10")
        .header(
            "Authorization",
            basic_auth_header(TEST_WEB_USER, TEST_WEB_PASS),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let matches: Vec<Value> =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(matches.len(), 1);
    let slots = matches[0]["pov_slots"].as_array().unwrap();
    // Ordered TOP first, then SUPPORT, even with 0 POVs uploaded
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0]["role"], "TOP");
    assert_eq!(slots[0]["champion"], "Ambessa");
    assert_eq!(slots[0]["uploaded"], false);
    assert_eq!(slots[0]["icon_url"], "/pov/assets/champions/Ambessa.png");
    assert_eq!(slots[1]["role"], "SUPPORT");
    assert_eq!(slots[1]["champion"], "Kai'Sa");
    assert_eq!(slots[1]["icon_url"], "/pov/assets/champions/KaiSa.png");
    assert_eq!(matches[0]["scoreboard"].as_array().unwrap().len(), 2);
}
