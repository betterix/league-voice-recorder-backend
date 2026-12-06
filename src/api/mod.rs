pub mod health;
pub mod pov;
pub mod recordings;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};

use crate::AppState;

const MAX_POV_BODY_BYTES: usize = 5 * 1024 * 1024 * 1024; // 5 GB

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health::get_health))
        .route("/recordings", get(recordings::list_recordings))
        .route(
            "/recordings/{game_id}",
            get(recordings::get_recording)
                .post(recordings::upload_recording)
                .patch(recordings::update_recording_metadata)
                .delete(recordings::delete_recording),
        )
        .route(
            "/recordings/{game_id}/download",
            get(recordings::download_recording),
        )
        .route(
            "/recordings/{game_id}/pov",
            post(pov::upload_pov).layer(DefaultBodyLimit::max(MAX_POV_BODY_BYTES)),
        )
        .route("/recordings/{game_id}/povs", get(pov::list_povs))
        .route(
            "/recordings/{game_id}/pov/{champion}/stream",
            get(pov::stream_pov),
        )
        .route(
            "/recordings/{game_id}/pov/{champion}",
            delete(pov::delete_pov),
        )
}
