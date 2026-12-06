use axum::Json;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::Utc;
use futures_util::TryStreamExt;
use serde::Deserialize;
use tracing::{error, info};

use crate::AppState;
use crate::api::recordings::{require_admin, require_read};
use crate::audio::storage::{
    StorageError, delete_pov_file, enqueue_pov_optimization, get_pov_path, serve_range_file,
    stream_save_pov_temp, validate_champion_name, validate_game_id,
};
use crate::db::models::{PovVideo, PovVideoResponse};
use crate::security::auth::authenticate_key;

const MAX_POV_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GB
const MAX_POV_MB: usize = 5120;

#[derive(Debug, Deserialize, Default)]
pub struct StreamAuthQuery {
    pub api_key: Option<String>,
}

fn storage_err_response(err: StorageError) -> (StatusCode, Json<serde_json::Value>) {
    let status = match &err {
        StorageError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        StorageError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(serde_json::json!({ "detail": err.to_string() })),
    )
}

/// Upload a player POV `.mp4` video for an existing match recording.
///
/// Allowed for `pull`, `upload`, and `admin` API keys **only if** the matching match
/// MP3 (`{game_id}`) already exists in `recordings`.
pub async fn upload_pov(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(game_id): Path<String>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    require_read(&headers, &state)?;

    let clean_id = validate_game_id(&game_id).map_err(storage_err_response)?;

    // Ensure matching MP3 exists in recordings table before accepting upload
    let match_exists: Option<(String,)> =
        sqlx::query_as("SELECT game_id FROM recordings WHERE game_id = ?1")
            .bind(&clean_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                error!("DB error checking match existence: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "detail": "Database error" })),
                )
            })?;

    if match_exists.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("Matching MP3 for game {} not found on server", clean_id)
            })),
        ));
    }

    let expected_sha256 = headers
        .get("x-checksum-sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut temp_file: Option<(std::path::PathBuf, u64, String)> = None;
    let mut champion_raw: Option<String> = None;
    let mut form_game_id: Option<String> = None;

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": format!("Invalid multipart payload: {}", e) })),
        )
    })? {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                if temp_file.is_some() {
                    if let Some((ref p, _, _)) = temp_file {
                        let _ = tokio::fs::remove_file(p).await;
                    }
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(
                            serde_json::json!({ "detail": "Multiple file fields are not allowed" }),
                        ),
                    ));
                }

                let byte_stream = field.map_err(std::io::Error::other);
                match stream_save_pov_temp(
                    byte_stream,
                    &clean_id,
                    expected_sha256.as_deref(),
                    &state.config.storage_dir,
                    MAX_POV_BYTES,
                    MAX_POV_MB,
                )
                .await
                {
                    Ok(saved) => temp_file = Some(saved),
                    Err(e) => return Err(storage_err_response(e)),
                }
            }
            "champion" => {
                let text = field.text().await.map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "detail": format!("Invalid champion field: {}", e) })),
                    )
                })?;
                champion_raw = Some(text);
            }
            "game_id" => {
                let text = field.text().await.map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "detail": format!("Invalid game_id field: {}", e) })),
                    )
                })?;
                form_game_id = Some(text);
            }
            _ => {}
        }
    }

    let (temp_path, file_size, sha256) = match temp_file {
        Some(v) => v,
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "detail": "Missing 'file' multipart field" })),
            ));
        }
    };

    // Helper to clean up temp_path on any subsequent validation/conflict/DB error
    let cleanup_temp = |p: std::path::PathBuf| async move {
        let _ = tokio::fs::remove_file(&p).await;
    };

    if let Some(ref fg) = form_game_id {
        let trimmed = fg.trim();
        if !trimmed.is_empty() && trimmed != clean_id {
            cleanup_temp(temp_path).await;
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "detail": "Form field game_id does not match URL game_id"
                })),
            ));
        }
    }

    let clean_champion = match champion_raw.as_deref().map(validate_champion_name) {
        Some(Ok(c)) => c,
        Some(Err(e)) => {
            cleanup_temp(temp_path).await;
            return Err(storage_err_response(e));
        }
        None => {
            cleanup_temp(temp_path).await;
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "detail": "Missing 'champion' multipart field" })),
            ));
        }
    };

    // Check duplicate (game_id, champion)
    let existing: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM pov_videos WHERE game_id = ?1 AND champion = ?2")
            .bind(&clean_id)
            .bind(&clean_champion)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                error!("DB error checking existing POV: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "detail": "Database error" })),
                )
            })?;

    if existing.is_some() {
        cleanup_temp(temp_path).await;
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "message": "POV already uploaded",
                "already_exists": true
            })),
        ));
    }

    let target_path = match get_pov_path(&clean_id, &clean_champion, &state.config.storage_dir) {
        Ok(p) => p,
        Err(e) => {
            cleanup_temp(temp_path).await;
            return Err(storage_err_response(e));
        }
    };

    if let Some(parent) = target_path.parent()
        && let Err(e) = tokio::fs::create_dir_all(parent).await
    {
        cleanup_temp(temp_path).await;
        error!("Failed to create POV directory: {}", e);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "Failed to store POV file" })),
        ));
    }

    if let Err(e) = tokio::fs::rename(&temp_path, &target_path).await {
        cleanup_temp(temp_path).await;
        error!("Failed to move POV temp file into place: {}", e);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "Failed to store POV file" })),
        ));
    }

    let filename = format!("{}_{}.mp4", clean_id, clean_champion);
    let now = Utc::now().to_rfc3339();

    if let Err(e) = sqlx::query(
        "INSERT INTO pov_videos (game_id, champion, filename, file_size, sha256, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&clean_id)
    .bind(&clean_champion)
    .bind(&filename)
    .bind(file_size as i64)
    .bind(&sha256)
    .bind(&now)
    .execute(&state.db)
    .await
    {
        let _ = tokio::fs::remove_file(&target_path).await;
        let msg = e.to_string();
        if msg.contains("UNIQUE") {
            return Err((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "message": "POV already uploaded",
                    "already_exists": true
                })),
            ));
        }
        error!(
            "DB insert error for POV {}/{}: {}",
            clean_id, clean_champion, e
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "Failed to save POV metadata" })),
        ));
    }

    // Non-blocking 1-at-a-time background faststart + fast 720p SVT-AV1 compression queue
    enqueue_pov_optimization(
        target_path,
        clean_id.clone(),
        clean_champion.clone(),
        state.db.clone(),
    );

    info!(
        "Uploaded POV {}/{} ({} bytes, sha256={})",
        clean_id, clean_champion, file_size, sha256
    );

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "success": true,
            "game_id": clean_id,
            "champion": clean_champion,
            "filename": filename,
            "file_size": file_size,
            "sha256": sha256
        })),
    ))
}

/// List all uploaded POVs for a match (`pull`, `upload`, `admin`).
pub async fn list_povs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(game_id): Path<String>,
) -> Result<Json<Vec<PovVideoResponse>>, (StatusCode, Json<serde_json::Value>)> {
    require_read(&headers, &state)?;
    let clean_id = validate_game_id(&game_id).map_err(storage_err_response)?;

    let match_exists: Option<(String,)> =
        sqlx::query_as("SELECT game_id FROM recordings WHERE game_id = ?1")
            .bind(&clean_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "detail": "Database error" })),
                )
            })?;

    if match_exists.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("Recording {} not found", clean_id)
            })),
        ));
    }

    let rows: Vec<PovVideo> = sqlx::query_as(
        "SELECT id, game_id, champion, filename, file_size, sha256, created_at
         FROM pov_videos WHERE game_id = ?1 ORDER BY created_at ASC",
    )
    .bind(&clean_id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "Database error" })),
        )
    })?;

    Ok(Json(rows.into_iter().map(PovVideoResponse::from).collect()))
}

/// Stream a POV `.mp4` with HTTP Range support (`206 Partial Content`).
/// Accepts `X-API-Key` header or `?api_key=` query parameter for `<video src>` usage.
pub async fn stream_pov(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StreamAuthQuery>,
    Path((game_id, champion)): Path<(String, String)>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let header_key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    let key = header_key.or(query.api_key.as_deref());
    if authenticate_key(key, &state.config).is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "detail": "Missing or invalid API key" })),
        ));
    }

    let clean_id = validate_game_id(&game_id).map_err(storage_err_response)?;
    let clean_champion = validate_champion_name(&champion).map_err(storage_err_response)?;

    let pov: Option<PovVideo> = sqlx::query_as(
        "SELECT id, game_id, champion, filename, file_size, sha256, created_at
         FROM pov_videos WHERE game_id = ?1 AND champion = ?2",
    )
    .bind(&clean_id)
    .bind(&clean_champion)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": "Database error" })),
        )
    })?;

    let pov = pov.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("POV {}/{} not found", clean_id, clean_champion)
            })),
        )
    })?;

    let path = get_pov_path(&clean_id, &clean_champion, &state.config.storage_dir)
        .map_err(storage_err_response)?;

    if !path.exists() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "detail": "POV video file missing on disk" })),
        ));
    }

    let range_header = headers.get("range").and_then(|v| v.to_str().ok());
    serve_range_file(&path, &pov.filename, "video/mp4", range_header, true)
        .await
        .map_err(storage_err_response)
}

/// Delete a single POV video (`admin` key only).
pub async fn delete_pov(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((game_id, champion)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_admin(&headers, &state)?;

    let clean_id = validate_game_id(&game_id).map_err(storage_err_response)?;
    let clean_champion = validate_champion_name(&champion).map_err(storage_err_response)?;

    let existing: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM pov_videos WHERE game_id = ?1 AND champion = ?2")
            .bind(&clean_id)
            .bind(&clean_champion)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "detail": "Database error" })),
                )
            })?;

    if existing.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("POV {}/{} not found", clean_id, clean_champion)
            })),
        ));
    }

    delete_pov_file(&clean_id, &clean_champion, &state.config.storage_dir).await;

    sqlx::query("DELETE FROM pov_videos WHERE game_id = ?1 AND champion = ?2")
        .bind(&clean_id)
        .bind(&clean_champion)
        .execute(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": "Failed to delete POV metadata" })),
            )
        })?;

    info!("Deleted POV {}/{}", clean_id, clean_champion);

    Ok(Json(serde_json::json!({
        "message": "POV deleted",
        "game_id": clean_id,
        "champion": clean_champion
    })))
}
