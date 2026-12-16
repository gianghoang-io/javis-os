---
bump: patch
title: "Fix autosync GhCli merge wiring"
---
## vi

### Sửa lỗi

- **Sa loi ke noi GhCli trong autosync.** Nhanh dong bo gio mang noi dung upstream thay vi cay co so. Quet ngoai chay tren cay da merge. URL upstream (https://) duoc xu ly bang FETCH_HEAD thay vi `git rev-parse`. `REVIEW_MODEL` duoc doc tu bien moi truong. `--dry-run` chay toan bo pipeline. Timeout cong cu co the cau hinh qua `SCAN_TOOL_TIMEOUT`.

## en

### Fixed

- **Fix autosync GhCli wiring.** Sync branch now carries upstream content rather than base tree. External scanners run against the merged tree. URL upstreams (https://) resolve via FETCH_HEAD instead of `git rev-parse`. `REVIEW_MODEL` env var is read. `--dry-run` exercises the full pipeline. Scanner tool timeout is configurable via `SCAN_TOOL_TIMEOUT`.
