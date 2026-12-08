# Transfer OS

Đọc `AGENTS.md` (làn, quy trình, điều cấm) và `docs/KE-HOACH.md` (kế hoạch, phase, task) trước khi làm.

- Kiểm tra: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
- Giao Codex: chỉ việc hàng loạt có đặc tả rõ (quy tắc app trong `rules/apps/`, các loại cài đặt Phase 2 sau khi có mẫu, chuỗi tiếng Việt, test theo mẫu). Phản biện hợp đồng bằng `codex exec -s read-only` trước khi chốt.
- Tiến độ: agent `pm` giữ `docs/TIEN-DO.md`. Mở PR hoặc hết phiên → gọi `pm` (`bao-cao-phien`); hỏi tiến độ → `pm` (`tong-hop`).
- Claude tự viết: VSS, journal hoàn tác, NetTransport, applier, giao diện.
