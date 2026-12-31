//! Quy tắc `qbittorrent-settings` cũ trùng `qbittorrent` (cùng mẫu tên, cùng mã winget; lead chính, #128) nên đã
//! gộp vào `rules/apps/qbittorrent.json`. Test giữ những gì quy tắc cũ bảo đảm: app qBittorrent vẫn mang
//! `qBittorrent.ini` và `%LOCALAPPDATA%\qBittorrent`, nhạy cảm (mật khẩu proxy/Web UI, tracker kèm passkey).

use std::path::{Path, PathBuf};

use tos_apps::rules::RuleSet;
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const USER: &str = "S-1-5-21-1-2-3-1001";

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps")
}

fn user() -> UserProfile {
    UserProfile {
        sid: Sid(USER.into()),
        account: r"MAY\an".into(),
        profile_dir: r"C:\Users\an".into(),
        is_domain: false,
    }
}

#[test]
fn duplicate_rule_is_gone() {
    assert!(!rules_dir().join("qbittorrent-settings.json").exists());
    let set = RuleSet::load(&rules_dir()).unwrap();
    assert!(set.by_name("qBittorrent Settings").is_none());
}

#[test]
fn qbittorrent_is_the_only_match() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in ["qBittorrent", "qBittorrent 5.0.1"] {
        let names: Vec<&str> = set.matching(name).iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["qBittorrent"], "{name}");
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("qBittorrent")
        );
    }
}

#[test]
fn merged_rule_covers_old_settings_paths() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    let rule = set.by_name("qBittorrent").unwrap();
    assert!(rule.sensitive);
    assert_eq!(rule.winget_id.as_deref(), Some("qBittorrent.qBittorrent"));
    let t = rule.resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    let under = |want: &LogicalPath| {
        t.files.iter().any(|f| {
            f.is_dir
                && f.path.root == want.root
                && want
                    .rel
                    .to_lowercase()
                    .starts_with(&format!("{}\\", f.path.rel.to_lowercase()))
                || f.path == *want
        })
    };
    for rel in [
        r"AppData\Roaming\qBittorrent\qBittorrent.ini",
        r"AppData\Local\qBittorrent",
    ] {
        let want = LogicalPath::new(PathRoot::Profile(sid.clone()), rel).unwrap();
        assert!(under(&want), "{rel}");
    }
    assert!(t.sensitive);
}
