//! Scanner → Planner → Packager → Applier → Verifier, journal hoàn tác, ánh xạ user/đường dẫn. Làn C.

// Test được gọi `Command::new` (clippy.toml `disallowed-methods`); bản lib không cfg(test) vẫn bị `clippy --all-targets` kiểm.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod agent_log;
pub mod app_apply;
#[cfg(test)]
mod app_apply_tests;
mod applier;
#[cfg(test)]
mod applier_tests;
#[cfg(windows)]
mod apps_src;
#[cfg(feature = "net")]
pub mod export_base;
#[cfg(feature = "net")]
pub mod import_base;
mod journal;
pub mod outlook;
mod planner;
mod profile;
pub mod received;
#[cfg(test)]
mod regkey_tests;
mod report;
mod rewrite;
mod route;
mod run;
#[cfg(windows)]
pub mod source;
mod streams;
pub mod tier_b;
#[cfg(test)]
mod tier_b_tests;
#[cfg(windows)]
pub mod win;

pub use applier::{
    DATA_CHILDREN, FILE_APPLIER, FileApplier, FsOps, Meta, SETTABLE_ATTRIBUTES, create_one,
    plain_data_root,
};
pub use journal::FileJournal;
pub use planner::{
    DestProbe, Job, LOW_SPACE_MARGIN, MIN_BUILD, NEW_PROFILE_BYTES, NOT_PROBED, TargetMachine,
    TargetUser, UninstallName, fmt_bytes, plan, plan_with, protected_drives, target_sid_of,
};
pub use profile::{
    PROFILE_APPLIER, ProfileApplier, ProfileCreated, ProfileOps, create_profile_journaled,
};
pub use report::{render_html, status_label, write_report};
pub use rewrite::{is_config_file, rewrite_bytes, rewrite_paths};
pub use route::{
    admin_applies_user_item, registry_target_user, signed_in_warning, signed_in_warnings,
};
pub use run::{AwakeGuard, SleepBlocker, init_file_log, init_screen_log};
pub use streams::{DroppedStream, copy_exact, normalize_user_streams};
