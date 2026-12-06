use std::collections::HashMap;
use std::sync::OnceLock;

use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::audio::storage::{
    delete_pov_file, get_pov_path, serve_range_file, validate_champion_name, validate_game_id,
};
use crate::db::models::{
    PovVideo, PovVideoResponse, Recording, RecordingMetadataResponse, now_iso,
};
use crate::pov::game_data::{ChampionIconCache, MatchPlayerStats, PovRoleSlot, build_game_view};
use crate::web::router::{check_pov_auth, escape_html};
use crate::{AppState, ClientIp};

const PLAYER_HTML: &str = include_str!("player.html");
const ICON_SVG: &[u8] = include_bytes!("../../web/assets/icon.svg");
const ICON_PNG: &[u8] = include_bytes!("../../web/assets/icon.png");
const ICON_ICO: &[u8] = include_bytes!("../../web/assets/icon.ico");
static ICON_CACHE: OnceLock<ChampionIconCache> = OnceLock::new();

fn icon_cache() -> &'static ChampionIconCache {
    ICON_CACHE.get_or_init(ChampionIconCache::new)
}

#[derive(Debug, Serialize)]
pub struct PovMatchView {
    #[serde(flatten)]
    pub recording: RecordingMetadataResponse,
    pub game_length: Option<i64>,
    pub game_mode: Option<String>,
    pub queue_type: Option<String>,
    pub team_win: Option<bool>,
    pub coach_notes: Option<String>,
    pub coach_notes_updated_by: Option<String>,
    pub coach_notes_updated_at: Option<String>,
    pub pov_slots: Vec<PovRoleSlot>,
    pub scoreboard: Vec<MatchPlayerStats>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(pov_player_page))
        .route("/assets/icon.svg", get(pov_icon_svg))
        .route("/assets/icon.png", get(pov_icon_png))
        .route("/assets/icon.ico", get(pov_icon_ico))
        .route("/api/matches", get(pov_list_matches))
        .route("/api/notes/{game_id}", put(pov_save_notes))
        .route("/assets/champions/{filename}", get(pov_champion_icon))
        .route("/stream/{game_id}/{champion}", get(pov_stream_video))
        .route("/api/{game_id}/{champion}", delete(pov_delete_video))
}

pub async fn pov_icon_svg(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_SVG,
    )
        .into_response())
}

pub async fn pov_icon_png(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_PNG,
    )
        .into_response())
}

pub async fn pov_icon_ico(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_ICO,
    )
        .into_response())
}

/// Serve the cloaked `/pov` multi-player POV VOD player UI.
pub async fn pov_player_page(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Response> {
    let (username, role) = check_pov_auth(&client_ip, &headers, &state).await?;
    let html = PLAYER_HTML
        .replace("__CLIENT_IP__", &escape_html(&client_ip))
        .replace("__USERNAME__", &escape_html(&username))
        .replace("__USER_ROLE__", &escape_html(&role));
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
        ],
        Html(html),
    ))
}

/// Serve locally cached champion square PNGs (downloaded from Data Dragon at most once).
pub async fn pov_champion_icon(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
    AxumPath(filename): AxumPath<String>,
) -> Result<Response, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;

    let champ = filename.strip_suffix(".png").unwrap_or(&filename);
    let clean_champ = validate_champion_name(champ)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    let path = icon_cache()
        .get_or_fetch_icon(&clean_champ, &state.config.storage_dir)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Champion icon not found").into_response())?;

    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| (StatusCode::NOT_FOUND, "Failed to read icon").into_response())?;

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response())
}

/// Return matches with their `pov_count`, role-ordered `pov_slots`, and `scoreboard`.
pub async fn pov_list_matches(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Result<Json<Vec<PovMatchView>>, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;

    let rows: Vec<Recording> = sqlx::query_as(
        "SELECT id, game_id, filename, file_size, duration, bitrate, sample_rate,
                sha256, team_tag, notes, match_date, created_at, updated_at
         FROM recordings
         ORDER BY created_at DESC
         LIMIT 200",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response())?;

    let mut responses: Vec<RecordingMetadataResponse> = rows.into_iter().map(Into::into).collect();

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
            let mut by_game: HashMap<String, Vec<PovVideoResponse>> = HashMap::new();
            for p in pov_rows {
                let gid = p.game_id.clone();
                by_game
                    .entry(gid)
                    .or_default()
                    .push(PovVideoResponse::from(p));
            }
            for resp in &mut responses {
                if let Some(mut povs) = by_game.remove(&resp.game_id) {
                    for p in &mut povs {
                        p.stream_url = format!("/pov/stream/{}/{}", resp.game_id, p.champion);
                    }
                    resp.pov_count = povs.len() as i64;
                    resp.povs = Some(povs);
                }
            }
        }
    }

    let mut notes_map: HashMap<String, (String, Option<String>, String)> = HashMap::new();
    if !responses.is_empty()
        && let Ok(note_rows) = sqlx::query_as::<_, (String, String, Option<String>, String)>(
            "SELECT game_id, notes, updated_by, updated_at FROM pov_notes",
        )
        .fetch_all(&state.db)
        .await
    {
        for (gid, notes, updated_by, updated_at) in note_rows {
            notes_map.insert(gid, (notes, updated_by, updated_at));
        }
    }

    let mut views = Vec::with_capacity(responses.len());
    for r in responses {
        let uploaded_povs = r.povs.as_deref().unwrap_or(&[]);
        let note_entry = notes_map.remove(&r.game_id);
        let (coach_notes, coach_notes_updated_by, coach_notes_updated_at) = match note_entry {
            Some((n, by, at)) => (Some(n), by, Some(at)),
            None => (None, None, None),
        };

        if let Some(parsed) =
            build_game_view(&r.game_id, &state.config.storage_dir, uploaded_povs).await
        {
            views.push(PovMatchView {
                recording: r,
                game_length: parsed.game_length,
                game_mode: parsed.game_mode,
                queue_type: parsed.queue_type,
                team_win: parsed.team_win,
                coach_notes,
                coach_notes_updated_by,
                coach_notes_updated_at,
                pov_slots: parsed.pov_slots,
                scoreboard: parsed.scoreboard,
            });
        } else {
            let fallback_slots = uploaded_povs
                .iter()
                .map(|p| PovRoleSlot {
                    role: "POV".to_string(),
                    champion: p.champion.clone(),
                    player_name: None,
                    uploaded: true,
                    filename: Some(p.filename.clone()),
                    file_size: Some(p.file_size),
                    sha256: Some(p.sha256.clone()),
                    stream_url: Some(p.stream_url.clone()),
                    icon_url: format!("/pov/assets/champions/{}.png", p.champion),
                })
                .collect();
            views.push(PovMatchView {
                recording: r,
                game_length: None,
                game_mode: None,
                queue_type: None,
                team_win: None,
                coach_notes,
                coach_notes_updated_by,
                coach_notes_updated_at,
                pov_slots: fallback_slots,
                scoreboard: Vec::new(),
            });
        }
    }

    Ok(Json(views))
}

/// Stream a POV `.mp4` over HTTP Range requests using the `/pov` web auth session.
pub async fn pov_stream_video(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
    AxumPath((game_id, champion)): AxumPath<(String, String)>,
) -> Result<Response, Response> {
    check_pov_auth(&client_ip, &headers, &state).await?;

    let clean_id = validate_game_id(&game_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;
    let clean_champion = validate_champion_name(&champion)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    let pov: Option<PovVideo> = sqlx::query_as(
        "SELECT id, game_id, champion, filename, file_size, sha256, created_at
         FROM pov_videos WHERE game_id = ?1 AND champion = ?2",
    )
    .bind(&clean_id)
    .bind(&clean_champion)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response())?;

    let pov = pov.ok_or_else(|| (StatusCode::NOT_FOUND, "POV not found").into_response())?;
    let path = get_pov_path(&clean_id, &clean_champion, &state.config.storage_dir)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    if !path.exists() {
        return Err((StatusCode::NOT_FOUND, "POV video missing on disk").into_response());
    }

    let range_hdr = headers.get("range").and_then(|v| v.to_str().ok());
    serve_range_file(&path, &pov.filename, "video/mp4", range_hdr, true)
        .await
        .map_err(IntoResponse::into_response)
}

/// Delete a POV video from the `/pov` web UI.
pub async fn pov_delete_video(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
    AxumPath((game_id, champion)): AxumPath<(String, String)>,
) -> Result<Json<serde_json::Value>, Response> {
    let (_user, role) = check_pov_auth(&client_ip, &headers, &state).await?;
    if role != "admin" {
        return Err((StatusCode::FORBIDDEN, "Administrator privileges required").into_response());
    }

    let clean_id = validate_game_id(&game_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;
    let clean_champion = validate_champion_name(&champion)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    delete_pov_file(&clean_id, &clean_champion, &state.config.storage_dir).await;
    let _ = sqlx::query("DELETE FROM pov_videos WHERE game_id = ?1 AND champion = ?2")
        .bind(&clean_id)
        .bind(&clean_champion)
        .execute(&state.db)
        .await;

    Ok(Json(serde_json::json!({
        "message": "POV deleted",
        "game_id": clean_id,
        "champion": clean_champion
    })))
}

#[derive(Debug, Deserialize)]
pub struct SaveCoachNotesPayload {
    pub notes: String,
}

/// Save coach review notes for a match (`coach` or `admin` role required).
pub async fn pov_save_notes(
    State(state): State<AppState>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    headers: HeaderMap,
    AxumPath(game_id): AxumPath<String>,
    Json(payload): Json<SaveCoachNotesPayload>,
) -> Result<Json<serde_json::Value>, Response> {
    let (username, role) = check_pov_auth(&client_ip, &headers, &state).await?;
    if role != "coach" && role != "admin" {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "detail": "Coach or Admin role required to edit notes" })),
        )
            .into_response());
    }

    let clean_id = validate_game_id(&game_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    let now = now_iso();
    sqlx::query(
        "INSERT INTO pov_notes (game_id, notes, updated_by, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(game_id) DO UPDATE SET
           notes = excluded.notes,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at",
    )
    .bind(&clean_id)
    .bind(&payload.notes)
    .bind(&username)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to save notes").into_response())?;

    Ok(Json(serde_json::json!({
        "saved": true,
        "game_id": clean_id,
        "notes": payload.notes,
        "updated_by": username,
        "updated_at": now
    })))
}
