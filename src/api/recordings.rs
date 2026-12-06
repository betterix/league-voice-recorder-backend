use axum::Json;
use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::AppState;
use crate::audio::storage::{
    build_range_download_response, delete_all_povs_for_game, delete_game_data_file,
    delete_recording_file, save_game_data_json, stream_save_upload, validate_game_id,
};
use crate::db::models::{
    PovVideo, PovVideoResponse, Recording, RecordingMetadataResponse, now_iso,
};
use crate::security::{Role, authenticate_key};

#[derive(Debug, Deserialize)]
pub struct ListRecordingsQuery {
    #[serde(default)]
    pub skip: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
    pub search: Option<String>,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, Serialize)]
pub struct RecordingListResponse {
    pub items: Vec<RecordingMetadataResponse>,
    pub total: i64,
    pub skip: i64,
    pub limit: i64,
}

#[derive(Debug, Serialize)]
pub struct MessageResponse {
    pub message: String,
    pub game_id: Option<String>,
}

pub(crate) fn require_read(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Role, (StatusCode, Json<serde_json::Value>)> {
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    match authenticate_key(key, &state.config) {
        Some(role) => Ok(role),
        None => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "detail": "Missing or invalid API key" })),
        )),
    }
}

fn require_write(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Role, (StatusCode, Json<serde_json::Value>)> {
    let role = require_read(headers, state)?;
    if role == Role::Pull {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "detail": "Forbidden: Pull key only possesses read-only permissions"
            })),
        ));
    }
    Ok(role)
}

pub(crate) fn require_admin(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Role, (StatusCode, Json<serde_json::Value>)> {
    let role = require_read(headers, state)?;
    if role != Role::Admin {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "detail": "Forbidden: Administrator access required to delete recordings"
            })),
        ));
    }
    Ok(role)
}

pub async fn list_recordings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListRecordingsQuery>,
) -> Result<Json<RecordingListResponse>, (StatusCode, Json<serde_json::Value>)> {
    require_read(&headers, &state)?;

    let skip = query.skip.max(0);
    let limit = query.limit.clamp(1, 100);

    let (items, total): (Vec<Recording>, i64) = if let Some(search) = &query.search {
        let pattern = format!("%{}%", search.trim());
        let count_row: (i64,) = sqlx::query_as(
            "SELECT COUNT(id) FROM recordings WHERE game_id LIKE ?1 OR team_tag LIKE ?1",
        )
        .bind(&pattern)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

        let rows = sqlx::query_as::<_, Recording>(
            r#"
            SELECT id, game_id, filename, file_size, duration, bitrate, sample_rate,
                   sha256, team_tag, notes, match_date, created_at, updated_at
            FROM recordings
            WHERE game_id LIKE ?1 OR team_tag LIKE ?1
            ORDER BY created_at DESC
            LIMIT ?2 OFFSET ?3
            "#,
        )
        .bind(&pattern)
        .bind(limit)
        .bind(skip)
        .fetch_all(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

        (rows, count_row.0)
    } else {
        let count_row: (i64,) = sqlx::query_as("SELECT COUNT(id) FROM recordings")
            .fetch_one(&state.db)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "detail": e.to_string() })),
                )
            })?;

        let rows = sqlx::query_as::<_, Recording>(
            r#"
            SELECT id, game_id, filename, file_size, duration, bitrate, sample_rate,
                   sha256, team_tag, notes, match_date, created_at, updated_at
            FROM recordings
            ORDER BY created_at DESC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .bind(limit)
        .bind(skip)
        .fetch_all(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

        (rows, count_row.0)
    };

    let mut responses: Vec<RecordingMetadataResponse> = items.into_iter().map(Into::into).collect();

    if !responses.is_empty() {
        let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
            "SELECT id, game_id, champion, filename, file_size, sha256, created_at FROM pov_videos WHERE game_id IN (",
        );
        let mut separated = qb.separated(", ");
        for r in &responses {
            separated.push_bind(&r.game_id);
        }
        separated.push_unseparated(") ORDER BY created_at ASC");

        if let Ok(pov_rows) = qb.build_query_as::<PovVideo>().fetch_all(&state.db).await {
            let mut by_game: std::collections::HashMap<String, Vec<PovVideoResponse>> =
                std::collections::HashMap::new();
            for p in pov_rows {
                let gid = p.game_id.clone();
                by_game
                    .entry(gid)
                    .or_default()
                    .push(PovVideoResponse::from(p));
            }
            for resp in &mut responses {
                if let Some(povs) = by_game.remove(&resp.game_id) {
                    resp.pov_count = povs.len() as i64;
                    resp.povs = Some(povs);
                }
            }
        }
    }

    Ok(Json(RecordingListResponse {
        items: responses,
        total,
        skip,
        limit,
    }))
}

pub async fn get_recording(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
) -> Result<Json<RecordingMetadataResponse>, (StatusCode, Json<serde_json::Value>)> {
    require_read(&headers, &state)?;
    let clean_id = validate_game_id(&game_id).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    let row = sqlx::query_as::<_, Recording>(
        r#"
        SELECT id, game_id, filename, file_size, duration, bitrate, sample_rate,
               sha256, team_tag, notes, match_date, created_at, updated_at
        FROM recordings
        WHERE game_id = ?1
        "#,
    )
    .bind(&clean_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    match row {
        Some(r) => {
            let mut resp: RecordingMetadataResponse = r.into();
            if let Ok(pov_rows) = sqlx::query_as::<_, PovVideo>(
                "SELECT id, game_id, champion, filename, file_size, sha256, created_at
                 FROM pov_videos WHERE game_id = ?1 ORDER BY created_at ASC",
            )
            .bind(&clean_id)
            .fetch_all(&state.db)
            .await
            {
                let povs: Vec<PovVideoResponse> =
                    pov_rows.into_iter().map(PovVideoResponse::from).collect();
                resp.pov_count = povs.len() as i64;
                if !povs.is_empty() {
                    resp.povs = Some(povs);
                }
            }
            Ok(Json(resp))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("Recording for Game ID '{clean_id}' not found")
            })),
        )),
    }
}

pub async fn download_recording(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    require_read(&headers, &state)?;
    let clean_id = validate_game_id(&game_id).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    let exists: Option<(i64,)> = sqlx::query_as("SELECT id FROM recordings WHERE game_id = ?1")
        .bind(&clean_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

    if exists.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("Recording for Game ID '{clean_id}' not found in database")
            })),
        ));
    }

    let range_hdr = headers.get("range").and_then(|v| v.to_str().ok());
    info!("Streaming download requested: game_id={clean_id}, range={range_hdr:?}");
    build_range_download_response(&clean_id, range_hdr, &state.config.storage_dir, false)
        .await
        .map_err(|e| {
            let res: Response = e.into_response();
            (
                res.status(),
                Json(serde_json::json!({ "detail": "Range download failed" })),
            )
        })
}

pub async fn upload_recording(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<RecordingMetadataResponse>), (StatusCode, Json<serde_json::Value>)> {
    require_write(&headers, &state)?;
    let clean_id = validate_game_id(&game_id).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    // Check duplicate in DB
    let existing: Option<(i64,)> = sqlx::query_as("SELECT id FROM recordings WHERE game_id = ?1")
        .bind(&clean_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

    if existing.is_some() {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "detail": format!("Recording for Game ID '{clean_id}' already exists in database")
            })),
        ));
    }

    let mut team_tag: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut match_date: Option<String> = None;
    let mut match_data_bytes: Option<Vec<u8>> = None;
    let mut upload_processed = None;

    let expected_sha256 = headers
        .get("x-checksum-sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": format!("Invalid multipart data: {e}") })),
        )
    })? {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                let res = stream_save_upload(
                    field,
                    &clean_id,
                    expected_sha256.as_deref(),
                    &state.config.storage_dir,
                    state.config.max_upload_bytes(),
                    state.config.max_upload_mb,
                )
                .await
                .map_err(|e| {
                    let err_str = e.to_string();
                    let resp: Response = e.into_response();
                    (
                        resp.status(),
                        Json(serde_json::json!({ "detail": err_str })),
                    )
                })?;
                upload_processed = Some(res);
            }
            "team_tag" => {
                if let Ok(text) = field.text().await {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        team_tag = Some(trimmed.to_string());
                    }
                }
            }
            "notes" => {
                if let Ok(text) = field.text().await {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        notes = Some(trimmed.to_string());
                    }
                }
            }
            "match_date" => {
                if let Ok(text) = field.text().await {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        match_date = Some(trimmed.to_string());
                    }
                }
            }
            "match_data" => {
                if let Ok(bytes) = field.bytes().await {
                    // Cap raw end-of-game JSON at 10 MB
                    if !bytes.is_empty() && bytes.len() <= 10 * 1024 * 1024 {
                        match_data_bytes = Some(bytes.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    let processed = match upload_processed {
        Some(p) => p,
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "detail": "Missing required 'file' multipart field" })),
            ));
        }
    };

    let filename = format!("{clean_id}.mp3");
    let now_str = now_iso();

    let insert_res = sqlx::query(
        r#"
        INSERT INTO recordings (
            game_id, filename, file_size, duration, bitrate, sample_rate,
            sha256, team_tag, notes, match_date, created_at, updated_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
        "#,
    )
    .bind(&clean_id)
    .bind(&filename)
    .bind(processed.audio_info.file_size as i64)
    .bind(processed.audio_info.duration)
    .bind(processed.audio_info.bitrate)
    .bind(processed.audio_info.sample_rate)
    .bind(&processed.sha256)
    .bind(&team_tag)
    .bind(&notes)
    .bind(&match_date)
    .bind(&now_str)
    .execute(&state.db)
    .await;

    if let Err(e) = insert_res {
        delete_recording_file(&clean_id, &state.config.storage_dir).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": format!("Database insertion failed: {e}") })),
        ));
    }

    if let Some(ref json_bytes) = match_data_bytes
        && let Err(e) = save_game_data_json(&clean_id, json_bytes, &state.config.storage_dir).await
    {
        tracing::warn!(
            "Ignored invalid match_data JSON for game_id={}: {}",
            clean_id,
            e
        );
    }

    let metadata = RecordingMetadataResponse {
        game_id: clean_id,
        filename,
        file_size: processed.audio_info.file_size as i64,
        duration: processed.audio_info.duration,
        bitrate: processed.audio_info.bitrate,
        sample_rate: processed.audio_info.sample_rate,
        upload_timestamp: now_str,
        team_tag,
        notes,
        match_date,
        sha256: processed.sha256,
        pov_count: 0,
        povs: None,
    };

    info!(
        "Uploaded recording: game_id={}, size={} bytes, duration={:.2}s, team_tag={}",
        metadata.game_id,
        metadata.file_size,
        metadata.duration,
        metadata.team_tag.as_deref().unwrap_or("none")
    );
    state.discord.notify_upload(&metadata, "API");

    Ok((StatusCode::CREATED, Json(metadata)))
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
pub struct UpdateRecordingMetadataRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub team_tag: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub notes: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub match_date: Option<Option<String>>,
}

fn normalize_optional_field(
    incoming: Option<Option<String>>,
    existing: Option<String>,
) -> Option<String> {
    match incoming {
        Some(Some(val)) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(None) => None,
        None => existing,
    }
}

/// Validates `game_id`, updates metadata fields in SQLite, and returns the updated record.
pub async fn apply_metadata_update(
    state: &AppState,
    game_id: &str,
    payload: UpdateRecordingMetadataRequest,
) -> Result<RecordingMetadataResponse, (StatusCode, Json<serde_json::Value>)> {
    let clean_id = validate_game_id(game_id).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    let existing = sqlx::query_as::<_, Recording>(
        r#"
        SELECT id, game_id, filename, file_size, duration, bitrate, sample_rate,
               sha256, team_tag, notes, match_date, created_at, updated_at
        FROM recordings
        WHERE game_id = ?1
        "#,
    )
    .bind(&clean_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    let mut rec = match existing {
        Some(r) => r,
        None => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "detail": format!("Recording for Game ID '{clean_id}' not found")
                })),
            ));
        }
    };

    rec.team_tag = normalize_optional_field(payload.team_tag, rec.team_tag);
    rec.notes = normalize_optional_field(payload.notes, rec.notes);
    rec.match_date = normalize_optional_field(payload.match_date, rec.match_date);
    rec.updated_at = now_iso();

    sqlx::query(
        r#"
        UPDATE recordings
        SET team_tag = ?1, notes = ?2, match_date = ?3, updated_at = ?4
        WHERE game_id = ?5
        "#,
    )
    .bind(&rec.team_tag)
    .bind(&rec.notes)
    .bind(&rec.match_date)
    .bind(&rec.updated_at)
    .bind(&clean_id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "detail": format!("Database update failed: {e}") })),
        )
    })?;

    info!(
        "Updated recording metadata: game_id={}, team_tag={}",
        rec.game_id,
        rec.team_tag.as_deref().unwrap_or("none")
    );

    Ok(rec.into())
}

pub async fn update_recording_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
    Json(payload): Json<UpdateRecordingMetadataRequest>,
) -> Result<Json<RecordingMetadataResponse>, (StatusCode, Json<serde_json::Value>)> {
    require_write(&headers, &state)?;
    let updated = apply_metadata_update(&state, &game_id, payload).await?;
    Ok(Json(updated))
}

pub async fn delete_recording(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
) -> Result<Json<MessageResponse>, (StatusCode, Json<serde_json::Value>)> {
    require_admin(&headers, &state)?;
    let clean_id = validate_game_id(&game_id).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "detail": e.to_string() })),
        )
    })?;

    let row: Option<(i64,)> = sqlx::query_as("SELECT id FROM recordings WHERE game_id = ?1")
        .bind(&clean_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "detail": e.to_string() })),
            )
        })?;

    if row.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "detail": format!("Recording for Game ID '{clean_id}' not found")
            })),
        ));
    }

    delete_recording_file(&clean_id, &state.config.storage_dir).await;
    delete_all_povs_for_game(&clean_id, &state.config.storage_dir).await;
    delete_game_data_file(&clean_id, &state.config.storage_dir).await;
    let _ = sqlx::query("DELETE FROM recordings WHERE game_id = ?1")
        .bind(&clean_id)
        .execute(&state.db)
        .await;

    info!("Deleted recording from database and disk: game_id={clean_id}");
    state.discord.notify_delete(&clean_id, "API");

    Ok(Json(MessageResponse {
        message: format!("Recording '{clean_id}' successfully deleted"),
        game_id: Some(clean_id),
    }))
}
