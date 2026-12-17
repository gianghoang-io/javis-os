---
bump: minor
title: "Automated upstream sync with security gate"
---
## vi
### Thêm mới
- **Đồng bộ hóa tự động từ upstream với cổng bảo mật.** Workflow hàng ngày tìm nạp thay đổi từ upstream, chạy kiểm tra bảo mật hybrid (gitleaks, semgrep, bandit, osv-scanner cộng bộ kiểm tra tùy chỉnh + AI adjudication), mở PR và tự động hợp nhất nếu kiểm tra sạch. Yêu cầu token dùng một lần (PAT) để bảo đảm PR kích hoạt CI và review. Xem `docs/upstream-autosync-setup.md` để cấu hình.

### Sửa lỗi
- **Sửa lỗi kết nối GhCli trong autosync.** Nhánh đồng bộ giờ mang nội dung upstream thay vì cây cơ sở. Quét ngoài chạy trên cây đã merge. URL upstream (https://) được xử lý bằng FETCH_HEAD thay vì `git rev-parse`. `REVIEW_MODEL` được đọc từ biến môi trường.

## en
### Added
- **Automated upstream sync with security gate.** Daily workflow fetches changes from upstream, runs hybrid security audit (gitleaks, semgrep, bandit, osv-scanner plus custom checks and AI adjudication), opens a PR and auto-merges if audit is clean. Requires fine-grained PAT to ensure PR triggers CI and review. See `docs/upstream-autosync-setup.md` for setup instructions.

### Fixed
- **Fix autosync GhCli wiring.** Sync branch now carries upstream content rather than base tree. External scanners run against the merged tree. URL upstreams (https://) resolve via FETCH_HEAD instead of `git rev-parse`. `REVIEW_MODEL` env var is read.
