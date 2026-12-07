use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::mp3::{AudioInfo, parse_mp3_file};

static GAME_ID_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").unwrap());

pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KB

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("Game ID cannot be empty")]
    EmptyGameId,
    #[error("Invalid Game ID: Directory traversal characters are forbidden")]
    DirectoryTraversal,
    #[error(
        "Invalid Game ID format: Allowed characters are alphanumeric, underscores, and hyphens (1-64 chars)"
    )]
    InvalidFormat,
    #[error("Security violation: Path escapes configured storage directory")]
    EscapesStorage,
    #[error("Recording for Game ID '{0}' already exists")]
    AlreadyExists(String),
    #[error("Uploaded file is empty")]
    EmptyFile,
    #[error("Upload exceeds maximum allowable limit of {0} MB")]
    PayloadTooLarge(usize),
    #[error("SHA-256 checksum mismatch (calculated: {0})")]
    ChecksumMismatch(String),
    #[error("Recording '{0}' not found on storage")]
    NotFound(String),
    #[error("Audio validation failed: {0}")]
    AudioValidation(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

impl IntoResponse for StorageError {
    fn into_response(self) -> Response {
        let (status, detail) = match &self {
            StorageError::EmptyGameId
            | StorageError::DirectoryTraversal
            | StorageError::InvalidFormat
            | StorageError::EscapesStorage
            | StorageError::EmptyFile
            | StorageError::ChecksumMismatch(_)
            | StorageError::AudioValidation(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            StorageError::AlreadyExists(_) => (StatusCode::CONFLICT, self.to_string()),
            StorageError::PayloadTooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, self.to_string()),
            StorageError::NotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            StorageError::Io(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Storage IO error: {e}"),
            ),
        };

        let body = serde_json::json!({ "detail": detail });
        (status, axum::Json(body)).into_response()
    }
}

pub fn validate_game_id(game_id: &str) -> Result<String, StorageError> {
    let clean_id = game_id.trim();
    if clean_id.is_empty() {
        return Err(StorageError::EmptyGameId);
    }
    if clean_id.contains("..")
        || clean_id.contains('/')
        || clean_id.contains('\\')
        || clean_id.contains('\0')
    {
        return Err(StorageError::DirectoryTraversal);
    }
    if !GAME_ID_REGEX.is_match(clean_id) {
        return Err(StorageError::InvalidFormat);
    }
    Ok(clean_id.to_string())
}

pub fn get_recording_path(game_id: &str, storage_dir: &Path) -> Result<PathBuf, StorageError> {
    let clean_id = validate_game_id(game_id)?;
    let base = storage_dir
        .canonicalize()
        .unwrap_or_else(|_| storage_dir.to_path_buf());
    let target = base.join(format!("{clean_id}.mp3"));
    Ok(target)
}

#[derive(Debug, Clone)]
pub struct ProcessedUpload {
    pub audio_info: AudioInfo,
    pub sha256: String,
}

pub async fn stream_save_upload<S, B, E>(
    mut stream: S,
    game_id: &str,
    expected_sha256: Option<&str>,
    storage_dir: &Path,
    max_upload_bytes: usize,
    max_upload_mb: usize,
) -> Result<ProcessedUpload, StorageError>
where
    S: futures_util::Stream<Item = Result<B, E>> + Unpin,
    B: bytes::Buf,
    E: std::error::Error + Send + Sync + 'static,
{
    let clean_id = validate_game_id(game_id)?;
    let target_path = get_recording_path(&clean_id, storage_dir)?;

    if target_path.exists() {
        return Err(StorageError::AlreadyExists(clean_id));
    }

    let temp_name = format!(".tmp_{}_{}.mp3", clean_id, Uuid::new_v4().simple());
    let temp_path = storage_dir.join(&temp_name);

    let mut temp_file = File::create(&temp_path).await?;
    let mut hasher = Sha256::new();
    let mut total_bytes = 0usize;

    let write_result: Result<(), StorageError> = async {
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| StorageError::AudioValidation(e.to_string()))?;
            let slice = chunk.chunk();
            if !slice.is_empty() {
                total_bytes += slice.len();
                if total_bytes > max_upload_bytes {
                    return Err(StorageError::PayloadTooLarge(max_upload_mb));
                }
                hasher.update(slice);
                temp_file.write_all(slice).await?;
            }
        }
        temp_file.flush().await?;
        Ok(())
    }
    .await;

    if let Err(e) = write_result {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(e);
    }

    if total_bytes == 0 {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(StorageError::EmptyFile);
    }

    let actual_sha256 = hex::encode(hasher.finalize());

    if let Some(expected) = expected_sha256 {
        let clean_expected = expected.trim().to_lowercase();
        if clean_expected
            .as_bytes()
            .ct_eq(actual_sha256.as_bytes())
            .unwrap_u8()
            != 1
        {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(StorageError::ChecksumMismatch(actual_sha256));
        }
    }

    // Mutagen/MPEG frame validation
    let temp_path_clone = temp_path.clone();
    let audio_info =
        match tokio::task::spawn_blocking(move || parse_mp3_file(&temp_path_clone)).await {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return Err(StorageError::AudioValidation(e.to_string()));
            }
            Err(join_err) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return Err(StorageError::AudioValidation(join_err.to_string()));
            }
        };

    // Atomic rename
    tokio::fs::rename(&temp_path, &target_path).await?;

    Ok(ProcessedUpload {
        audio_info,
        sha256: actual_sha256,
    })
}

pub fn parse_range_header(range_header: &str, file_size: u64) -> Option<(u64, u64)> {
    if !range_header.starts_with("bytes=") {
        return None;
    }
    let spec = &range_header[6..].trim();
    if spec.contains(',') {
        return None;
    }

    let parts: Vec<&str> = spec.split('-').collect();
    if parts.len() != 2 {
        return None;
    }

    let start_str = parts[0].trim();
    let end_str = parts[1].trim();

    if !start_str.is_empty() && !end_str.is_empty() {
        let start = start_str.parse::<u64>().ok()?;
        let mut end = end_str.parse::<u64>().ok()?;
        if start > end || start >= file_size {
            return None;
        }
        if end >= file_size {
            end = file_size - 1;
        }
        Some((start, end))
    } else if !start_str.is_empty() && end_str.is_empty() {
        let start = start_str.parse::<u64>().ok()?;
        if start >= file_size {
            return None;
        }
        Some((start, file_size - 1))
    } else if start_str.is_empty() && !end_str.is_empty() {
        let suffix_len = end_str.parse::<u64>().ok()?;
        if suffix_len == 0 {
            return None;
        }
        let start = file_size.saturating_sub(suffix_len);
        Some((start, file_size - 1))
    } else {
        None
    }
}

pub async fn serve_range_file(
    target_path: &Path,
    filename: &str,
    content_type: &str,
    range_header: Option<&str>,
    inline: bool,
) -> Result<Response, StorageError> {
    if !target_path.exists() {
        return Err(StorageError::NotFound(filename.to_string()));
    }

    let metadata = tokio::fs::metadata(target_path).await?;
    let file_size = metadata.len();
    let disposition_type = if inline { "inline" } else { "attachment" };
    let content_disposition = format!("{disposition_type}; filename=\"{filename}\"");

    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        content_disposition.parse().unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        "private, no-cache, no-transform".parse().unwrap(),
    );
    headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());

    let mut file = File::open(target_path).await?;

    if let Some(range_str) = range_header {
        match parse_range_header(range_str, file_size) {
            Some((start, end)) => {
                let length = end - start + 1;
                file.seek(SeekFrom::Start(start)).await?;
                let limited_file = file.take(length);
                let stream = ReaderStream::with_capacity(limited_file, CHUNK_SIZE);
                let body = Body::from_stream(stream);

                headers.insert(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{file_size}").parse().unwrap(),
                );
                headers.insert(header::CONTENT_LENGTH, length.to_string().parse().unwrap());

                let mut response = Response::new(body);
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                *response.headers_mut() = headers;
                return Ok(response);
            }
            None => {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                headers.insert(
                    header::CONTENT_RANGE,
                    format!("bytes */{file_size}").parse().unwrap(),
                );
                *response.headers_mut() = headers;
                return Ok(response);
            }
        }
    }

    headers.insert(
        header::CONTENT_LENGTH,
        file_size.to_string().parse().unwrap(),
    );
    let stream = ReaderStream::with_capacity(file, CHUNK_SIZE);
    let body = Body::from_stream(stream);

    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    *response.headers_mut() = headers;
    Ok(response)
}

pub async fn build_range_download_response(
    game_id: &str,
    range_header: Option<&str>,
    storage_dir: &Path,
    inline: bool,
) -> Result<Response, StorageError> {
    let clean_id = validate_game_id(game_id)?;
    let target_path = get_recording_path(&clean_id, storage_dir)?;
    let filename = format!("{clean_id}.mp3");
    serve_range_file(&target_path, &filename, "audio/mpeg", range_header, inline).await
}

pub fn validate_champion_name(champion: &str) -> Result<String, StorageError> {
    let clean = champion.trim();
    if clean.is_empty() {
        return Err(StorageError::AudioValidation(
            "Champion name cannot be empty".to_string(),
        ));
    }
    if clean.contains("..") || clean.contains('/') || clean.contains('\\') {
        return Err(StorageError::DirectoryTraversal);
    }
    if !GAME_ID_REGEX.is_match(clean) {
        return Err(StorageError::AudioValidation(
            "Invalid champion format: Allowed characters are alphanumeric, underscores, and hyphens (1-64 chars)"
                .to_string(),
        ));
    }
    Ok(clean.to_string())
}

pub fn get_pov_dir(game_id: &str, storage_dir: &Path) -> Result<PathBuf, StorageError> {
    let clean_id = validate_game_id(game_id)?;
    let base = storage_dir
        .canonicalize()
        .unwrap_or_else(|_| storage_dir.to_path_buf());
    Ok(base.join("povs").join(clean_id))
}

pub fn get_pov_path(
    game_id: &str,
    champion: &str,
    storage_dir: &Path,
) -> Result<PathBuf, StorageError> {
    let clean_id = validate_game_id(game_id)?;
    let clean_champ = validate_champion_name(champion)?;
    let dir = get_pov_dir(&clean_id, storage_dir)?;
    Ok(dir.join(format!("{clean_id}_{clean_champ}.mp4")))
}

pub async fn stream_save_pov_temp<S, B, E>(
    mut stream: S,
    game_id: &str,
    expected_sha256: Option<&str>,
    storage_dir: &Path,
    max_pov_bytes: u64,
    max_pov_mb: usize,
) -> Result<(PathBuf, u64, String), StorageError>
where
    S: futures_util::Stream<Item = Result<B, E>> + Unpin,
    B: bytes::Buf,
    E: std::error::Error + Send + Sync + 'static,
{
    let pov_dir = get_pov_dir(game_id, storage_dir)?;
    tokio::fs::create_dir_all(&pov_dir).await?;

    let temp_name = format!(".tmp_pov_{}_{}.mp4", game_id, Uuid::new_v4().simple());
    let temp_path = pov_dir.join(temp_name);

    let mut temp_file = File::create(&temp_path).await?;
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;

    let write_result: Result<(), StorageError> = async {
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| StorageError::AudioValidation(e.to_string()))?;
            let slice = chunk.chunk();
            if !slice.is_empty() {
                total_bytes += slice.len() as u64;
                if total_bytes > max_pov_bytes {
                    return Err(StorageError::PayloadTooLarge(max_pov_mb));
                }
                hasher.update(slice);
                temp_file.write_all(slice).await?;
            }
        }
        temp_file.flush().await?;
        Ok(())
    }
    .await;

    if let Err(e) = write_result {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(e);
    }

    if total_bytes == 0 {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(StorageError::EmptyFile);
    }

    let actual_sha256 = hex::encode(hasher.finalize());

    if let Some(expected) = expected_sha256 {
        let clean_expected = expected.trim().to_lowercase();
        if clean_expected
            .as_bytes()
            .ct_eq(actual_sha256.as_bytes())
            .unwrap_u8()
            != 1
        {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(StorageError::ChecksumMismatch(actual_sha256));
        }
    }

    Ok((temp_path, total_bytes, actual_sha256))
}

pub fn spawn_faststart_optimization(mp4_path: PathBuf) {
    tokio::spawn(async move {
        apply_faststart(&mp4_path).await;
    });
}

async fn apply_faststart(mp4_path: &Path) {
    let faststart_tmp = mp4_path.with_extension("faststart.tmp.mp4");
    let output = tokio::process::Command::new("ffmpeg")
        .arg("-y")
        .arg("-i")
        .arg(mp4_path)
        .arg("-c")
        .arg("copy")
        .arg("-movflags")
        .arg("+faststart")
        .arg(&faststart_tmp)
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() && faststart_tmp.exists() => {
            if let Err(e) = tokio::fs::rename(&faststart_tmp, mp4_path).await {
                tracing::warn!("Failed to atomically replace MP4 after faststart: {e}");
                let _ = tokio::fs::remove_file(&faststart_tmp).await;
            } else {
                tracing::info!("Applied ffmpeg +faststart to {}", mp4_path.display());
            }
        }
        _ => {
            let _ = tokio::fs::remove_file(&faststart_tmp).await;
        }
    }
}

async fn probe_video_info(mp4_path: &Path) -> Option<(String, Option<u64>)> {
    let out = tokio::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,bit_rate",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
        ])
        .arg(mp4_path)
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines().map(str::trim);
    let codec = lines.next()?.to_ascii_lowercase();
    if codec.is_empty() {
        return None;
    }
    let bit_rate = lines.next().and_then(|s| s.parse::<u64>().ok());
    Some((codec, bit_rate))
}

async fn compute_file_sha256_streaming(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

struct PovOptimizeJob {
    mp4_path: PathBuf,
    game_id: String,
    champion: String,
    db: crate::db::DbPool,
}

static POV_OPTIMIZE_TX: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<PovOptimizeJob>> =
    std::sync::OnceLock::new();

fn pov_optimize_sender() -> &'static tokio::sync::mpsc::UnboundedSender<PovOptimizeJob> {
    POV_OPTIMIZE_TX.get_or_init(|| {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PovOptimizeJob>();
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                run_pov_optimize_job(job).await;
            }
        });
        tx
    })
}

/// Queue 1-at-a-time background faststart + SVT-AV1 compression for uploaded POV MP4s.
pub fn enqueue_pov_optimization(
    mp4_path: PathBuf,
    game_id: String,
    champion: String,
    db: crate::db::DbPool,
) {
    let _ = pov_optimize_sender().send(PovOptimizeJob {
        mp4_path,
        game_id,
        champion,
        db,
    });
}

async fn run_pov_optimize_job(job: PovOptimizeJob) {
    if !job.mp4_path.exists() {
        return;
    }

    // 1. Immediate +faststart remux so seeking works right away
    apply_faststart(&job.mp4_path).await;

    // 2. Skip AV1 transcode if already AV1/HEVC, <= 2 Mbps, or ffprobe/ffmpeg not present
    let Some((codec, bit_rate)) = probe_video_info(&job.mp4_path).await else {
        return;
    };
    if codec == "av1" || codec == "hevc" {
        tracing::info!(
            "POV {}/{} is already {}; skipping re-encode",
            job.game_id,
            job.champion,
            codec
        );
        return;
    }
    if let Some(bps) = bit_rate
        && bps <= 2_000_000
    {
        tracing::info!(
            "POV {}/{} bitrate ({} bps) is already <= 2 Mbps; skipping re-encode",
            job.game_id,
            job.champion,
            bps
        );
        return;
    }

    let orig_size = match tokio::fs::metadata(&job.mp4_path).await {
        Ok(m) => m.len(),
        Err(_) => return,
    };

    let av1_tmp = job.mp4_path.with_extension("av1.tmp.mp4");
    tracing::info!(
        "Starting fast background SVT-AV1 (-preset 10) compression for {}/{} (codec={}, size={} bytes)",
        job.game_id,
        job.champion,
        codec,
        orig_size
    );

    let out = tokio::process::Command::new("ffmpeg")
        .arg("-y")
        .arg("-i")
        .arg(&job.mp4_path)
        .args([
            "-c:v",
            "libsvtav1",
            "-preset",
            "10",
            "-crf",
            "38",
            "-g",
            "240",
            "-threads",
            "2",
            "-c:a",
            "libopus",
            "-b:a",
            "64k",
            "-movflags",
            "+faststart",
        ])
        .arg(&av1_tmp)
        .output()
        .await;

    match out {
        Ok(res) if res.status.success() && av1_tmp.exists() => {
            let new_size = tokio::fs::metadata(&av1_tmp)
                .await
                .map(|m| m.len())
                .unwrap_or(u64::MAX);
            if new_size > 0 && new_size < orig_size && job.mp4_path.exists() {
                if let Err(e) = tokio::fs::rename(&av1_tmp, &job.mp4_path).await {
                    tracing::warn!("Failed to replace MP4 with AV1 version: {e}");
                    let _ = tokio::fs::remove_file(&av1_tmp).await;
                    return;
                }
                if let Ok((final_size, final_sha)) =
                    compute_file_sha256_streaming(&job.mp4_path).await
                {
                    let _ = sqlx::query(
                        "UPDATE pov_videos SET file_size = ?1, sha256 = ?2 WHERE game_id = ?3 AND champion = ?4",
                    )
                    .bind(final_size as i64)
                    .bind(&final_sha)
                    .bind(&job.game_id)
                    .bind(&job.champion)
                    .execute(&job.db)
                    .await;

                    let saved_pct = ((orig_size - final_size) as f64 / orig_size as f64) * 100.0;
                    tracing::info!(
                        "Compressed POV {}/{} to AV1: {} -> {} bytes ({:.1}% smaller)",
                        job.game_id,
                        job.champion,
                        orig_size,
                        final_size,
                        saved_pct
                    );
                }
            } else {
                let _ = tokio::fs::remove_file(&av1_tmp).await;
            }
        }
        _ => {
            let _ = tokio::fs::remove_file(&av1_tmp).await;
        }
    }
}

pub async fn delete_pov_file(game_id: &str, champion: &str, storage_dir: &Path) -> bool {
    if let Ok(path) = get_pov_path(game_id, champion, storage_dir)
        && path.exists()
    {
        return tokio::fs::remove_file(path).await.is_ok();
    }
    false
}

pub async fn delete_all_povs_for_game(game_id: &str, storage_dir: &Path) {
    if let Ok(dir) = get_pov_dir(game_id, storage_dir)
        && dir.exists()
    {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}

pub async fn delete_recording_file(game_id: &str, storage_dir: &Path) -> bool {
    if let Ok(path) = get_recording_path(game_id, storage_dir)
        && path.exists()
    {
        return tokio::fs::remove_file(path).await.is_ok();
    }
    false
}

pub fn get_game_data_path(game_id: &str, storage_dir: &Path) -> Result<PathBuf, StorageError> {
    let clean_id = validate_game_id(game_id)?;
    let dir = storage_dir.join("game_data");
    Ok(dir.join(format!("{clean_id}.json")))
}

pub async fn save_game_data_json(
    game_id: &str,
    json_bytes: &[u8],
    storage_dir: &Path,
) -> Result<PathBuf, StorageError> {
    if json_bytes.is_empty() {
        return Err(StorageError::EmptyFile);
    }
    // Validate JSON syntax before persisting
    serde_json::from_slice::<serde_json::Value>(json_bytes)
        .map_err(|e| StorageError::AudioValidation(format!("Invalid match_data JSON: {e}")))?;

    let target_path = get_game_data_path(game_id, storage_dir)?;
    if let Some(parent) = target_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let tmp_path = target_path.with_extension("json.tmp");
    tokio::fs::write(&tmp_path, json_bytes).await?;
    tokio::fs::rename(&tmp_path, &target_path).await?;
    Ok(target_path)
}

pub async fn delete_game_data_file(game_id: &str, storage_dir: &Path) -> bool {
    if let Ok(path) = get_game_data_path(game_id, storage_dir)
        && path.exists()
    {
        return tokio::fs::remove_file(path).await.is_ok();
    }
    false
}
