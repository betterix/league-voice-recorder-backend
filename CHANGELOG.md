# Changelog

## [1.4.4] - 2026-12-25

### Changed & Dependencies
- **Full Dependency & Toolchain Refresh**:
  - Updated direct dependencies in `Cargo.toml` (`tokio` `1.54 -> 1.55`, `uuid` `1.29 -> 1.30`) and all lockfile dependencies (`aws-lc-rs` `1.19.0 -> 1.20.0`, `aws-lc-sys` `0.47.0 -> 0.48.0`, `hyper-rustls` `0.27.10 -> 0.27.11`, `hyper-util` `0.1.21 -> 0.1.22`, `thiserror` `2.0.21 -> 2.0.24`, `libc` `0.2.191 -> 0.2.192`, `mio` `1.2.5 -> 1.2.6`, `rand` `0.10.4 -> 0.10.5`, `tracing-core` `0.1.36 -> 0.1.37`, `pem` `4.0.0 -> 4.0.1`, `indexmap` `2.14.2 -> 2.15.0`, plus `cargo update` across 37 packages).
  - Verified against Rust `1.101.0` with `cargo fmt`, `clippy`, full integration test suite, and rootless `alpine:3.25` container testing.

## [1.4.3] - 2026-12-08

### Security & Changed
- **Removed Python Fail2ban — Pure-Rust Rootless Enforcement**:
  - Replaced external Python `fail2ban`, `iptables`, `su-exec`, `bash`, and `docker/entrypoint.sh` with native in-process enforcement in `InMemoryRateLimiter::record_http_error_ban` (`3x` HTTP `401`/`403`/`429` within `10m` -> `1d` ban for untrusted IPs).
  - Container now runs strictly rootless as `appuser` (`10001`) with `read_only: true` and zero `NET_ADMIN` capability.
  - Updated base runtime image to `alpine:3.25` (PR #7) and added `ARG CARGO_PROFILE=release` to `Dockerfile`.
- **Zero-Downtime Multi-Replica Support (`REUSE_PORT` + Graceful Drain)**:
  - Added `REUSE_PORT` (`SO_REUSEPORT` via `socket2`) so multiple instances/containers can bind `:8443` simultaneously for zero-downtime rolling updates with `network_mode: host`.
  - Added graceful `SIGTERM`/`SIGINT` connection draining (`axum_server::Handle::graceful_shutdown`).

## [1.4.2] - 2026-12-07

### Changed
- **Moved Screen Recording / POV Feature to `feat/screen-recording`**:
  - Removed `/pov` web player, MP4 upload/stream/delete endpoints, `ffmpeg` dependency, `game_data/{game_id}.json`, and `pov_videos` / `pov_notes` from `main` (preserved in `feat/screen-recording`).
  - Kept all `/web` enhancements on `main`: multi-user `web_users` accounts (`viewer` / `coach` / `admin`), strong password generator, per-row password eye reveal, in-place password reset (`PATCH /web/api/users/{username}/password`), collapsible **Active Banned & Rate-Limited IPs** / **IP Activity & Traffic Stream** dropdowns, and embedded `web/assets/icon.*` favicons.

## [1.4.1] - 2026-12-07

### Changed
- **2-Core Friendly Sequential POV AV1 Compression**:
  - Updated background `pov_videos` optimizer to probe both `codec_name` and `bit_rate` via `ffprobe`.
  - Skips re-encoding for `av1`, `hevc`, or streams already `<= 2 Mbps` (applying instant `< 0.3s` `+faststart` only).
  - Uses faster `libsvtav1 -preset 10 -crf 38 -g 240 -threads 2` + `libopus 64k` on larger H.264/high-bitrate uploads.

## [1.4.0] - 2026-12-06

### Added
- **Multi-Player POV MP4 Video Pipeline (`v0.7.1+` Client Contract)**:
  - `POST /api/v1/recordings/{game_id}/pov`: Chunked streaming uploads up to 5 GB for `pull`, `upload`, and `admin` keys when the matching match MP3 exists (`404` otherwise, `409` on duplicate `(game_id, champion)`, optional `X-Checksum-SHA256` validation).
  - `GET /api/v1/recordings/{game_id}/povs` and `pov_count` / `povs` metadata on `/api/v1/recordings` and `/api/v1/recordings/{game_id}`.
  - `GET /api/v1/recordings/{game_id}/pov/{champion}/stream`: HTTP Range (`206 Partial Content`) MP4 streaming.
  - `DELETE /api/v1/recordings/{game_id}/pov/{champion}` (`admin` only) and cascading cleanup when deleting a parent match recording.
- **Background `+faststart` & Sequential AV1 Compression**:
  - Immediate `ffmpeg -c copy -movflags +faststart` remuxing for instant browser seeking, followed by a 1-by-1 background queue running native 1080p `libsvtav1 -preset 8 -crf 38` + `libopus 64k` compression (skipping already-AV1 files and updating `file_size`/`sha256` in SQLite).
- **End-of-Game Match Data (`recordings/game_data/{game_id}.json`)**:
  - Optional `match_data` multipart field on `POST /api/v1/recordings/{game_id}`, saved atomically under `recordings/game_data/{game_id}.json` and cleaned up on recording delete.
- **Synced `/pov` Web VOD Player**:
  - Role-ordered champion slots (`TOP`, `JUNGLE`, `MID`, `ADC`, `SUPPORT`) with locally cached Data Dragon champion icons (`recordings/assets/champions/{champion}.png`, normalizing names like `Kai'Sa`, `Lee Sin`, `Nunu & Willump`, `Wukong`) shown even before POVs are uploaded.
  - Synced `currentTime`, play/pause state, and playback speed (`0.5x` / `1x` / `1.5x` / `2x`) when switching champion POVs.
  - YouTube-style right-click context menu (`Loop`, `Copy timestamp [MM:SS]`, `Mute`, `Picture-in-Picture`, `Fullscreen`, and live `Stats for nerds` overlay).
  - **Coach Review Notes** editor next to the video (`PUT /pov/api/notes/{game_id}`) with `⏱ + [MM:SS]` timestamp insertion for `coach`/`admin` roles and clickable timestamp jumps for `viewer` accounts.
  - `WIN`/`LOSS` badge next to the Game ID and scroll-down End-of-Game Match Stats scoreboard.
- **Multi-User Web Accounts & Optional Country Geolocation**:
  - `web_users` SQLite table with `viewer`, `coach`, and `admin` roles, `/web` Security tab management (`GET/POST /web/api/users`, `PATCH /web/api/users/{username}/password`, `DELETE /web/api/users/{username}`), strong 16-char password generator, per-row password eye reveal, and in-place password reset.
  - Optional `WEB_ALLOWED_COUNTRIES` env restriction for `/pov` (open to any country when unset) while `/web` remains strictly IP-whitelisted via `WEB_ALLOWED_IPS`.
  - Embedded `web/assets/icon.{svg,png,ico}` favicons on `/web` and `/pov` (keeping `/` cloaked).
  - Collapsible dropdowns for **Active Banned & Rate-Limited IPs** and **IP Activity & Traffic Stream** in `/web`.
