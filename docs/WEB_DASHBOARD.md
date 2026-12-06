# Embedded Web Dashboard (`/web`)

The backend includes a zero-dependency, self-contained administrative web interface embedded directly into the compiled binary.

---

## 1. Security & IP Cloaking

Access to `/web` is protected by two layers:

1. **IP Whitelist Enforcement**:
   - Only client IPs matching `WEB_ALLOWED_IPS` (comma-separated IP addresses or subnets) can access the interface.
   - Unauthorized IPs receive `404 Not Found` (rather than `401` or `403`), completely cloaking the existence of the management dashboard from port scanners.
   - Localhost (`127.0.0.1`, `::1`) and local Docker bridge networks are permitted by default for local maintenance. Set `0.0.0.0` to permit access from any IP.

2. **HTTP Basic Authentication**:
   - Prompts for `WEB_USERNAME` and `WEB_PASSWORD` (configured in `.env`).
   - Constant-time verification prevents brute-force timing attacks.
   - 5 failed attempts trigger a 10-minute ban on the client IP.

---

## 2. Dashboard Features

### 2.1 Scrim Recordings View
- Real-time disk storage capacity cards (Total, Used, Free).
- Interactive search filter matching Game IDs, team tags, or match dates.
- In-browser HTML5 audio player (`/web/stream/{game_id}`) for instant review.
- Direct MP3 download button (`/web/download/{game_id}`).
- Manual file upload form with progress indicator.
- Administrative delete button with confirmation dialog.

### 2.2 Security & Threat Audit View
- Live counter of actively blocked scanner IPs.
- Categorized IP traffic stream (`download`, `suspicious`, `blocked`, `api`).
- **Bot Shield Badges**:
  - 🏠 **Residential ISP**: Normal human player connections.
  - ☁️ **Datacenter / VPS**: Automated scanners, AWS/DigitalOcean bots, and cloud crawlers.
- One-click IP unban and quota reset.
- Manual IP permanent ban form.
- Collapsible **Active Banned & Rate-Limited IPs** and **IP Activity & Traffic Stream** dropdowns.
- **Web Login Users Manager** (`/web/api/users`): Create/delete accounts (`viewer`, `coach`, `admin`), auto-generate strong 16-character passwords, view/hide stored passwords with an eye toggle, and reset passwords in-place (`PATCH /web/api/users/{username}/password`).

---

## 3. Synced Multi-Player POV VOD Player (`/pov`)

- **Role-Based Access & Geolocation**:
  - Uses accounts created in `/web` (plus the primary `.env` admin).
  - Optional `WEB_ALLOWED_COUNTRIES` env setting restricts `/pov` by country via cached `ip-api.com` lookups while leaving `/web` strictly locked to `WEB_ALLOWED_IPS`. When `WEB_ALLOWED_COUNTRIES` is empty, `/pov` is accessible from any country with a valid login.
- **Role-Ordered Champion Slots**:
  - Parses uploaded End-of-Game JSON (`recordings/game_data/{game_id}.json`) to display `TOP`, `JUNGLE`, `MID`, `ADC`, and `SUPPORT` slots with locally cached Data Dragon champion icons (`recordings/assets/champions/{champion}.png`) — even before a player's POV is uploaded.
- **Synced Playback & YouTube-Style Controls**:
  - Preserves `currentTime`, play/pause state, and playback speed (`0.5x` / `1x` / `1.5x` / `2x`) when switching champion POVs.
  - Right-click video menu (`Loop`, `Copy timestamp [MM:SS]`, `Mute`, `Picture-in-Picture`, `Fullscreen`, and live `Stats for nerds` overlay).
- **Coach Review Notes**:
  - Dedicated notes panel next to the video (`PUT /pov/api/notes/{game_id}`) with `⏱ + [MM:SS]` timestamp insertion for `coach` and `admin` roles, and read-only view with clickable timestamp jumps for `viewer` accounts.
- **End-of-Game Match Stats**:
  - `WIN` / `LOSS` badge next to the Game ID and a scroll-down scoreboard (K/D/A, CS, Gold, Damage, Vision).
