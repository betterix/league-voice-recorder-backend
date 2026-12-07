# Release Notes — v1.4.1

**League Voice Recorder Backend v1.4.1** optimizes background POV video processing for low-core servers (2–4 vCPU) and documents the AWS cloud scale roadmap.

## What's Changed
- **Fast `-preset 10` AV1 Compression on Large H.264 Uploads Only**:
  - Immediately applies `ffmpeg -c copy -movflags +faststart` for instant browser seeking.
  - Automatically skips re-encoding when the upload is already `av1`, `hevc`, or `<= 2 Mbps`.
  - Runs 1-by-1 background `libsvtav1 -preset 10 -crf 38 -g 240 -threads 2` + `libopus 64k` compression on larger H.264/high-bitrate uploads, keeping `new_size < orig_size` safety checks and updating `file_size` + `sha256` in SQLite.
- **AWS Architecture Roadmap**: Added `docs/FUTURE_IDEAS.md` covering EC2 `t4g.nano` + IAM Role, S3 Glacier Instant Retrieval lifecycle, Presigned `PUT` uploads, and CloudFront OAC signed streaming.
