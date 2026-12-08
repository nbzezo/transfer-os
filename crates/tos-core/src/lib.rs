//! Scanner → Planner → Packager → Applier → Verifier, journal hoàn tác, ánh xạ user/đường dẫn. Làn C.

mod applier;
#[cfg(test)]
mod applier_tests;
mod journal;
mod rewrite;

pub use applier::{FILE_APPLIER, FileApplier, FsOps, Meta, SETTABLE_ATTRIBUTES};
pub use journal::FileJournal;
pub use rewrite::{is_config_file, rewrite_bytes, rewrite_paths};
