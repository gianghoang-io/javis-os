---
bump: patch
title: "Fix autosync GhCli merge wiring"
---
## vi
Sa loi ke noi GhCli: nhanh dong bo gio mang noi dung upstream, quet ngoai vi tren cay da merge, URL upstream hoat dong dung, REVIEW_MODEL duoc doc, --dry-run chay toan bo pipeline, timeout cong cu co the cau hinh.

## en
Fix autosync GhCli wiring: sync branch now carries upstream content, external scanners run against the merged tree, URL upstreams resolve correctly, REVIEW_MODEL is read, --dry-run exercises the full pipeline, scanner tool timeout is configurable.
