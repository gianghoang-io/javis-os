---
bump: minor
title: Autosync opens a draft PR instead of an issue when upstream merge has conflicts
---
## vi
### Thêm mới
- **Autosync xử lý conflict hợp lý hơn.** Khi đồng bộ upstream sinh ra conflict ở file không thuộc sở hữu, pipeline commit marker conflict lên nhánh, mở draft PR kèm hướng dẫn resolve, và bỏ qua bước scan/AI - thay vì mở Issue như trước.
- **merge=ours cho file PROTECTED.** `.gitattributes` cấu hình `merge=ours` cho các file fork tự quản (`docker-compose*.yml`, `server/deploy_info.py`, `.github/workflows/publish-image.yml`) để upstream không ghi đè được.
- **Draft PR guard cho CI và reviewer.** Các job trong `ci.yml` và `review.yml` tự động bỏ qua draft PR và chạy lại khi PR được mark ready for review.

## en
### Added
- **Autosync now handles conflicts gracefully.** When an upstream sync produces conflicts in non-owned files, the pipeline commits the conflict markers to the branch, opens a draft PR with resolution steps, and skips scan/AI adjudication - replacing the previous behaviour of opening an Issue.
- **merge=ours for PROTECTED files.** `.gitattributes` now registers `merge=ours` for all fork-owned files (`docker-compose*.yml`, `server/deploy_info.py`, `.github/workflows/publish-image.yml`) so upstream changes to those files auto-resolve without conflict.
- **Draft PR guard for CI and reviewer.** All jobs in `ci.yml` and `review.yml` now skip draft PRs and re-trigger automatically when the PR is marked ready for review.
