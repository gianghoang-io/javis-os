---
bump: patch
title: "Fix autosync GhCli merge wiring"
---
## vi

### Sửa lỗi

- **Sửa lỗi kết nối GhCli trong autosync.** Nhánh đồng bộ giờ mang nội dung upstream thay vì cây cơ sở. Quét ngoài chạy trên cây đã merge. URL upstream (https://) được xử lý bằng FETCH_HEAD thay vì `git rev-parse`. `REVIEW_MODEL` được đọc từ biến môi trường. `--dry-run` chạy toàn bộ pipeline. Timeout công cụ có thể cấu hình qua `SCAN_TOOL_TIMEOUT`.

## en

### Fixed

- **Fix autosync GhCli wiring.** Sync branch now carries upstream content rather than base tree. External scanners run against the merged tree. URL upstreams (https://) resolve via FETCH_HEAD instead of `git rev-parse`. `REVIEW_MODEL` env var is read. `--dry-run` exercises the full pipeline. Scanner tool timeout is configurable via `SCAN_TOOL_TIMEOUT`.
