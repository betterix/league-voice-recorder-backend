pub mod auth;
pub mod router;

use axum::Router;
use axum::routing::{delete, get, patch, post};

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(router::get_dashboard_ui))
        .route("/assets/icon.svg", get(router::web_icon_svg))
        .route("/assets/icon.png", get(router::web_icon_png))
        .route("/assets/icon.ico", get(router::web_icon_ico))
        .route("/api/recordings", get(router::get_web_recordings))
        .route(
            "/api/users",
            get(router::web_list_users).post(router::web_create_user),
        )
        .route("/api/users/{username}", delete(router::web_delete_user))
        .route(
            "/api/users/{username}/password",
            patch(router::web_reset_user_password),
        )
        .route("/api/security/blocked-ips", get(router::get_blocked_ips))
        .route(
            "/api/security/unblock/{ip}",
            post(router::unblock_banned_ip),
        )
        .route("/api/security/block/{ip}", post(router::manual_ban_ip))
        .route("/api/security/activity", get(router::get_ip_activity))
        .route("/download/{game_id}", get(router::web_download_recording))
        .route("/stream/{game_id}", get(router::web_stream_recording))
        .route("/upload/{game_id}", post(router::web_upload_recording))
        .route(
            "/recordings/{game_id}",
            patch(router::web_update_recording_metadata).delete(router::web_delete_recording),
        )
}
