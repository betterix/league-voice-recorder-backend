# REST API Reference (`/api/v1`)

All endpoints under `/api/v1` require authentication via the `X-API-Key` HTTP header.

---

## 1. Health & Diagnostics

### `GET /api/v1/health`
Returns runtime health status, version, storage capacity, and total recording count.

- **Required Roles**: `PULL`, `UPLOAD`, or `ADMIN`.
- **Response `200 OK`**:
```json
{
  "status": "ok",
  "version": "1.4.1",
  "authenticated_role": "pull",
  "storage_total_bytes": 104857600000,
  "storage_used_bytes": 12582912000,
  "storage_free_bytes": 92274688000,
  "recording_count": 42
}
```

---

## 2. Recordings API

### `POST /api/v1/recordings/{game_id}`
Uploads and registers a scrimmage audio recording.

- **Required Roles**: `UPLOAD` or `ADMIN`. (Callers with `PULL_KEY` receive `403 Forbidden`).
- **Headers**:
  - `X-API-Key`: Required upload or admin key.
  - `X-Checksum-SHA256`: Optional client-calculated 64-character SHA-256 hex digest for integrity verification.
- **Multipart Form Fields**:
  - `file`: Required MP3 binary file stream.
  - `team_tag`: Optional team identifier (e.g., `T1`, `G2`).
  - `notes`: Optional scrim notes or champion draft notes.
  - `match_date`: Optional ISO date string.
- **Response `201 Created`**:
```json
{
  "game_id": "8018190134",
  "filename": "8018190134.mp3",
  "file_size": 25165824,
  "duration": 1845.2,
  "bitrate": 128000,
  "sample_rate": 44100,
  "upload_timestamp": "2026-11-17T10:00:00Z",
  "team_tag": "T1",
  "notes": "Game 1 vs GenG",
  "match_date": "2026-11-17",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

---

### `GET /api/v1/recordings`
Lists recorded scrimmage audio files with pagination and search.

- **Required Roles**: `PULL`, `UPLOAD`, or `ADMIN`.
- **Query Parameters**:
  - `skip`: Records offset to skip (default: `0`).
  - `limit`: Maximum records to return (default: `50`, max: `100`).
  - `search`: Substring search matching `game_id` or `team_tag`.
- **Response `200 OK`**:
```json
{
  "items": [
    {
      "game_id": "8018190134",
      "filename": "8018190134.mp3",
      "file_size": 25165824,
      "duration": 1845.2,
      "bitrate": 128000,
      "sample_rate": 44100,
      "upload_timestamp": "2026-11-17T10:00:00Z",
      "team_tag": "T1",
      "notes": "Game 1 vs GenG",
      "match_date": "2026-11-17",
      "sha256": "e3b0c442..."
    }
  ],
  "total": 1,
  "skip": 0,
  "limit": 50
}
```

---

### `GET /api/v1/recordings/{game_id}`
Retrieves metadata for a specific game recording.

- **Required Roles**: `PULL`, `UPLOAD`, or `ADMIN`.
- **Response `200 OK`**: Returns `RecordingMetadataResponse` object.
- **Error `404 Not Found`**: When game ID does not exist.

---

### `PATCH /api/v1/recordings/{game_id}`
Updates metadata (`team_tag`, `notes`, `match_date`) for an existing recording without re-uploading the MP3 file.

- **Required Roles**: `UPLOAD` or `ADMIN`. (`PULL` callers receive `403 Forbidden`).
- **Request Body (`application/json`)**: Omitted fields are left unchanged; `null` or empty strings clear the field.
```json
{
  "team_tag": "T1",
  "notes": "Updated scrim notes",
  "match_date": "2026-11-27"
}
```
- **Response `200 OK`**: Returns the updated `RecordingMetadataResponse` object.
- **Error `404 Not Found`**: When game ID does not exist.

---

### `GET /api/v1/recordings/{game_id}/download`
Streams the recording audio file with full HTTP Range request support.

- **Required Roles**: `PULL`, `UPLOAD`, or `ADMIN`.
- **Headers**:
  - `Range`: Optional byte range specification (`bytes=0-1048575`).
- **Response `200 OK`**: Full audio stream with `Content-Disposition: attachment`.
- **Response `206 Partial Content`**: Partial byte stream with `Content-Range: bytes start-end/total`.
- **Response `416 Range Not Satisfiable`**: If range is out of bounds.

---

### `DELETE /api/v1/recordings/{game_id}`
Deletes recording audio, associated POV videos (`povs/{game_id}/`), and end-of-game JSON (`game_data/{game_id}.json`) from storage and purges metadata from the database.

- **Required Roles**: `ADMIN` ONLY. (`UPLOAD` and `PULL` callers receive `403 Forbidden`).
- **Response `200 OK`**:
```json
{
  "message": "Recording '8018190134' successfully deleted",
  "game_id": "8018190134"
}
```

---

## 3. Multi-Player POV Video Endpoints (`/pov`)

### `POST /api/v1/recordings/{game_id}/pov`
Uploads a player POV `.mp4` video (up to 5 GB, streamed in 64 KB chunks) for an existing match recording.

- **Required Roles**: `PULL`, `UPLOAD`, or `ADMIN` — **only if** the matching MP3 (`{game_id}`) already exists (`404 Not Found` otherwise).
- **Multipart Fields**:
  - `file`: `.mp4` video stream.
  - `champion`: Champion name (sanitized to alphanumeric/`_`/`-`, `400 Bad Request` if empty).
  - `game_id`: Optional form field matching URL `{game_id}`.
- **Optional Header**: `X-Checksum-SHA256` (`400 Bad Request` on mismatch).
- **Background Processing**: Immediately runs `ffmpeg -c copy -movflags +faststart`, then queues 1-by-1 background `libsvtav1` (`-preset 10 -crf 38 -threads 2`) + `libopus` (`64k`) compression for large (`> 2 Mbps`) non-HEVC/AV1 uploads and updates `file_size` / `sha256` in SQLite.
- **Response `201 Created`** (`409 Conflict` if `(game_id, champion)` already exists):
```json
{
  "success": true,
  "game_id": "8018190134",
  "champion": "Ambessa",
  "filename": "8018190134_Ambessa.mp4",
  "file_size": 35029132,
  "sha256": "..."
}
```

### `GET /api/v1/recordings/{game_id}/povs`
Lists all uploaded POV videos for `{game_id}`. (`PULL`, `UPLOAD`, or `ADMIN`).

### `GET /api/v1/recordings/{game_id}/pov/{champion}/stream`
Streams the POV `.mp4` with HTTP Range support (`206 Partial Content`, `Accept-Ranges: bytes`, `Content-Type: video/mp4`). Accepts `X-API-Key` header or `?api_key=` query parameter.

### `DELETE /api/v1/recordings/{game_id}/pov/{champion}`
Deletes a specific POV `.mp4` from disk and database. (`ADMIN` only, `403 Forbidden` otherwise).
