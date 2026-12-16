---
bump: minor
title: "Automated upstream sync with security gate"
---
## vi
### Thêm mới
- **Đồng bộ hóa tự động từ upstream với cổng bảo mật.** Workflow hàng ngày tìm nạp thay đổi từ upstream, chạy kiểm tra bảo mật hybrid (gitleaks, semgrep, bandit, osv-scanner cộng bộ kiểm tra tùy chỉnh + AI adjudication), mở PR và tự động hợp nhất nếu kiểm tra sạch. Yêu cầu token dùng một lần (PAT) để bảo đảm PR kích hoạt CI và review. Xem `docs/upstream-autosync-setup.md` để cấu hình.

## en
### Added
- **Automated upstream sync with security gate.** Daily workflow fetches changes from upstream, runs hybrid security audit (gitleaks, semgrep, bandit, osv-scanner plus custom checks and AI adjudication), opens a PR and auto-merges if audit is clean. Requires fine-grained PAT to ensure PR triggers CI and review. See `docs/upstream-autosync-setup.md` for setup instructions.
