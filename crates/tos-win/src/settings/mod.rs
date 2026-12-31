//! Cài đặt hệ thống (Phase 2): mỗi loại một file, một cặp `Collector`/`Applier`.
//!
//! Quy ước chung cho mọi loại:
//! - `Collector::name()` và `Applier::name()` trả đúng snake_case của `SettingKind`
//!   (`"env_var"`, `"wifi_profile"`...); `JournalEntry::owner` dùng cùng tên đó.
//! - Mỗi cài đặt là một `SettingItem { kind, name, payload }`. `payload` là struct serde riêng
//!   của loại, ghi tài liệu (dạng JSON mẫu) trong doc comment của struct.
//! - Manifest đến từ máy khác là dữ liệu không tin cậy: applier đọc payload bằng
//!   `serde_json::from_value` (hỏng → `Failed`, không panic) và kiểm lại bộ lọc của collector.
//! - Mục của máy: `owner = None`, collector `RunContext::Admin`. Mục của user: `owner = SID nguồn`,
//!   collector `RunContext::User`, applier chạy trong phiên user đích và ghi HKCU của phiên đó.
//!   `JournalEntry::user` = SID đích (`ctx.sid_map[owner]`, không có thì chính owner).
//!   Hoàn tác mục user có thể chạy ở nơi khác (agent): ghi vào hive của `JournalEntry::user`
//!   (`HKEY_USERS\<SID>` nếu đã nạp, không thì nạp `NTUSER.DAT` rồi gỡ; `hive.rs`,
//!   `common::UserRegistry`), không bao giờ vào HKCU của tiến trình hoàn tác; thiếu SID → lỗi.
//! - Nội dung file đi kèm cài đặt (font, hình nền, `rasphone.pbk`) đi bằng luồng của mục
//!   (`SettingItem::streams`, ADR 0010; `stream.rs`), payload chỉ giữ metadata và tên luồng.
//!   Payload nhắc luồng không có trong `streams` → `Manual`. Base64 cũ (`common::Blob`) chỉ đọc
//!   khi `ApplyContext::manifest_version == 1`. Chỗ trống trên máy đích: `space::setting_space`.
//! - Mục chạy bằng API của phiên user (máy in, ổ mạng, VPN; ADR 0007): applier và `undo` chỉ
//!   chạy trong phiên của user đó (`common::require_session_user`), hoàn tác đi qua `UserOp::Undo`.
//! - Collector/applier là hàm thư viện, không giả định chạy trong agent: mọi lần ghi journal đi
//!   qua `&mut dyn Journal` được truyền vào (GUI cài Journal chuyển tiếp qua IPC).
//! - Thứ tự: đọc trạng thái hiện tại → `JournalAction::Setting { kind, name, undo }` → mới sửa máy.
//!   `undo` là struct serde riêng đủ để trả lại trạng thái cũ, kể cả "chưa có".
//!   `undo()` lặp lại được (đặt lại giá trị cũ / xóa nếu trước đó chưa có).
//! - Máy đích đã giống hệt → `Skipped`. `ItemResult::message` tiếng Việt.
//! - Nơi đọc/ghi registry nhận khóa gốc làm tham số để test dùng
//!   `HKCU\Software\TransferOS-test\<tên duy nhất>` (xóa khi xong); test không đụng cài đặt thật.

pub mod certificate;
pub mod classes;
pub mod cloud;
pub(crate) mod common;
pub mod credential;
pub mod devconfig;
pub mod drive;
pub mod env;
pub mod font;
pub mod guard;
pub(crate) mod hive;
pub mod hosts;
pub mod personalization;
pub mod power;
pub mod printer;
pub mod proxy;
pub mod regional;
pub mod service;
pub mod shortcut;
pub mod space;
pub(crate) mod stream;
pub mod task;
pub mod vpn;
pub mod wifi;

pub use guard::{runs_elevated, sddl_secure};
