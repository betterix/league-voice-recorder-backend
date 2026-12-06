# Release Notes — v1.4.0

**League Voice Recorder Backend v1.4.0** introduces full multi-player POV MP4 video support, End-of-Game match data integration, a synced `/pov` VOD review player with Coach Review Notes, sequential background AV1 compression, and multi-user web access control.

---

## Highlights

### 1. Multi-Player POV Video Pipeline (`v0.7.1+` Client Support)
- **POV Upload (`POST /api/v1/recordings/{game_id}/pov`)**: Streams `.mp4` files up to **5 GB** in 64 KB chunks with optional `X-Checksum-SHA256` verification. Allowed for `pull`, `upload`, and `admin` keys whenever the matching match `.mp3` already exists on the server.
- **HTTP Range Streaming (`GET /api/v1/recordings/{game_id}/pov/{champion}/stream`)**: Full `206 Partial Content` byte-range streaming for instant HTML5 `<video>` seeking.
- **Automatic `+faststart` & 1-by-1 Background AV1 Compression**: Immediately remuxes with `ffmpeg -movflags +faststart` for instant playback, then queues non-AV1 uploads sequentially (`1` job at a time) through native 1080p `libsvtav1 -preset 8 -crf 38` + `libopus 64k` to cut storage usage without lagging uploads or streaming.

### 2. End-of-Game Match Data & Local Champion Icon Cache
- `POST /api/v1/recordings/{game_id}` accepts an optional `match_data` JSON field stored at `recordings/game_data/{game_id}.json` (automatically purged on recording deletion).
- Champion square icons are downloaded from Data Dragon **at most once** and cached locally under `recordings/assets/champions/` (handling special names such as `Kai'Sa`, `Lee Sin`, `Nunu & Willump`, `Renata Glasc`, and `Wukong`).

### 3. Synced `/pov` VOD Player & Coach Review Notes
- **Role-Ordered POV Switcher**: Displays `TOP`, `JUNGLE`, `MID`, `ADC`, and `SUPPORT` champion icon cards even before all 5 players finish uploading, preserving exact timestamp, play/pause state, and playback speed (`0.5x`–`2x`) when switching POVs.
- **YouTube-Style Right-Click Video Panel**: Right-click the video for `Loop`, `Copy timestamp [MM:SS]`, `Mute`, `Picture-in-Picture`, `Fullscreen`, and a live `Stats for nerds` overlay.
- **Coach Review Notes**: Side-by-side editor for `coach` and `admin` accounts with a `⏱ + [MM:SS]` timestamp button, plus read-only clickable timestamp jumps for `viewer` accounts.
- **Match Outcome & Stats**: `WIN`/`LOSS` badge next to the Game ID and a scroll-down End-of-Game scoreboard.

### 4. Multi-User Web Accounts & Optional Country Geolocation
- Create, reset, and delete `viewer`, `coach`, and `admin` logins in the `/web` Security tab with an auto-generate strong password button and per-row password reveal toggle.
- Optional `WEB_ALLOWED_COUNTRIES` configuration restricts `/pov` by country while keeping `/web` strictly locked to `WEB_ALLOWED_IPS` (when unset, `/pov` is open to any country with a valid login).
- Custom `web/assets/icon.*` favicons on `/web` and `/pov` while keeping `/` cloaked.
