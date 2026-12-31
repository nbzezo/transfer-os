//! Quét ứng dụng, phân loại Xanh/Vàng/Đỏ, engine quy tắc, cài winget, chép nguyên khối. Làn A.
//!
//! Quy tắc ứng dụng nằm ở `rules/apps/*.json` (mỗi app một file), xem `rules/README.md`.
//!
//! Mỗi task Phase 4 sở hữu một module để nhiều agent làm song song không giẫm file nhau:
//!
//! | Module | Task |
//! |---|---|
//! | [`scan`] | P4-1 quét app đã cài, khử trùng, bỏ theo `excluded.json` |
//! | [`winget`] | P4-2 tìm mã winget, chấm độ tin cậy |
//! | [`rules`] | P4-3 engine quy tắc |
//! | [`heuristic`] | P4-4 đoán thư mục/khóa cho app chưa có quy tắc |
//! | [`classify`] | P4-5 phân loại Xanh/Vàng/Đỏ |
//! | [`install`] | P4-6 cài trên máy đích |
//! | [`browser`] | P4-8 trình duyệt |
//! | [`outlook`] | P4-9 Outlook |
//! | [`never`] | Đường dẫn/khóa không bao giờ chép (dùng chung) |
//! | [`runtime`] | P5-4 runtime app tầng B cần |
//! | [`tier_b`] | P5-1 phần tầng B của `AppRecord` (thành phần, exe chính, chặn), logic thuần |
//!
//! Quy tắc từng app (P4-7) là file `rules/apps/<slug>.json` và test `tests/rule_<slug>.rs`, không sửa mã ở đây.

// Test được gọi `Command::new` (clippy.toml `disallowed-methods`); bản lib không cfg(test) vẫn bị `clippy --all-targets` kiểm.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod browser;
pub mod build;
pub mod classify;
pub mod heuristic;
pub mod install;
#[cfg(windows)]
pub mod install_win;
pub mod never;
pub mod outlook;
pub mod rules;
pub mod runtime;
pub mod scan;
pub mod tier_b;
pub mod winget;

pub use rules::{AppRule, PATH_VARS, load_rules, slug};
pub use winget::is_winget_id;
