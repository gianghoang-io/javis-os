---
bump: patch
title: "Fix invalid semgrep flag in autosync scanner"
---
## vi
### Sửa lỗi
- **Sửa cờ semgrep không hợp lệ trong cổng bảo mật autosync.** Scanner dùng `--disable-nosemgrep` (không tồn tại), khiến semgrep thoát với mã 2 và cổng luôn bị chặn fail-closed - semgrep chưa từng quét được lần nào. Đổi thành cờ đúng `--disable-nosem`.

## en
### Fixed
- **Fix invalid semgrep flag in the autosync security gate.** The scanner passed `--disable-nosemgrep` (not a real flag), so semgrep exited with code 2 and the gate always blocked fail-closed - semgrep never actually scanned. Changed to the correct `--disable-nosem`.
