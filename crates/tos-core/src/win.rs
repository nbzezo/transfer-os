//! Nối lõi với API Windows thật (`tos-win`): `FsOps`, `SleepBlocker`, thông tin máy đích.
//! Không có `unsafe` ở đây.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tos_model::{ModelError, Sid};
use tos_win::{backup, disk, locks, nofollow, privilege, profile, system};

use crate::applier::{FsOps, Meta};
use crate::planner::{DestProbe, TargetMachine, TargetUser, protected_drives, same_account};
use crate::profile::{ProfileCreated, ProfileOps};
use crate::run::SleepBlocker;

/// `FsOps` trên NTFS thật: BackupRead/BackupWrite, SDDL, thuộc tính, không đi theo reparse point.
/// Ghi file của user khác cần `privilege::enable_backup_restore()` trước.
pub struct WinFs;

impl FsOps for WinFs {
    fn copy_full(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        // `to` là file giữ chỗ rỗng của journal, hoặc chưa có (hoàn tác đã xóa trước).
        Ok(backup::copy_file(from, to, true)?)
    }

    fn read_meta(&self, path: &Path) -> Result<Meta, ModelError> {
        Ok(Meta {
            sddl: Some(tos_win::walk::read_sddl(path)?),
            attributes: backup::attributes(path)?,
        })
    }

    fn write_meta(
        &self,
        path: &Path,
        sddl: Option<&str>,
        attributes: u32,
    ) -> Result<(), ModelError> {
        // Thuộc tính trước: chủ sở hữu luôn đổi được DACL, còn DACL mới có thể không cho ta
        // ghi thuộc tính nữa (khi không có SeRestore).
        backup::set_attributes(path, attributes)?;
        if let Some(s) = sddl {
            backup::set_sddl(path, s)?;
        }
        Ok(())
    }

    /// Mở từng cấp theo handle (R-P1-14), rồi flush thư mục để tên mới còn sau mất điện.
    fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        let (root, from_rel) = nofollow::split_volume(from)?;
        let (to_root, to_rel) = nofollow::split_volume(to)?;
        if root != to_root {
            return Err(ModelError::Other(format!(
                "đổi tên khác ổ: {} → {}",
                from.display(),
                to.display()
            )));
        }
        nofollow::rename_no_replace_beneath(&root, &from_rel, &to_rel)?;
        match to.parent() {
            Some(dir) => sync_dir(dir),
            None => Ok(()),
        }
    }

    fn protect_dir(&self, dir: &Path) -> Result<(), ModelError> {
        if privilege::is_elevated()? {
            return Ok(backup::protect_dir(dir, backup::ADMIN_ONLY_DIR_SDDL)?);
        }
        // Không chạy admin: chỉ gặp trong test (tos-cli thật đòi admin ở `main`, agent chạy
        // SYSTEM). Đặt `O:BA` sẽ bị Windows từ chối, còn bỏ user này khỏi DACL thì tự khóa mình
        // ngoài thư mục. Nên vẫn khóa (chặn user khác), giữ thêm quyền cho chính user này.
        let me = tos_win::profile::current_user_sid()?;
        tracing::warn!(
            dir = %dir.display(),
            "journal: not elevated, journal directory also grants the current user"
        );
        Ok(backup::protect_dir(
            dir,
            &format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})"),
        )?)
    }
}

/// `SetThreadExecutionState`: bật và tắt trên cùng một luồng (`AwakeGuard` lo việc này).
pub struct WinSleep;

impl SleepBlocker for WinSleep {
    fn block(&self) -> Result<(), ModelError> {
        Ok(system::set_keep_awake(true)?)
    }

    fn release(&self) {
        if let Err(e) = system::set_keep_awake(false) {
            tracing::warn!(error = %e, "release keep-awake");
        }
    }
}

/// Flush mục thư mục (file vừa tạo/đổi tên) xuống đĩa.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), ModelError> {
    Ok(backup::sync_dir(dir)?)
}

/// Thu thập máy này làm máy đích: user có hồ sơ (ProfileList), cộng các tài khoản trong
/// `accounts` (tên user đích người dùng chọn) chưa đăng nhập lần nào (`profile_dir = None`),
/// chỗ trống từng ổ, thư mục chuẩn, ổ cần bảo vệ. `journal_dir`: nơi đặt journal (lấy chữ ổ).
pub fn detect_target(accounts: &[&str], journal_dir: &Path) -> Result<TargetMachine, ModelError> {
    let mut users: Vec<TargetUser> = profile::list_profiles()?
        .into_iter()
        .map(|p| TargetUser {
            account: p.user.account,
            sid: p.user.sid,
            profile_dir: Some(p.user.profile_dir),
        })
        .collect();
    for name in accounts {
        if users.iter().any(|u| same_account(&u.account, name)) {
            continue;
        }
        // Không có tài khoản thì để planner báo "máy mới chưa có tài khoản ...".
        if let Ok((sid, account)) = profile::lookup_account_name(name)
            && !users.iter().any(|u| u.sid == sid)
        {
            users.push(TargetUser {
                profile_dir: WinProfiles.find(&sid)?,
                account,
                sid,
            });
        }
    }
    let vols = disk::volumes()?;
    let mut free_bytes: BTreeMap<char, u64> = vols.iter().map(|v| (v.letter, v.free)).collect();
    let profiles_dir = profile::profiles_directory()?;
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    let journal_drive = journal_dir
        .to_str()
        .and_then(|s| {
            let s = s.strip_prefix(r"\\?\").unwrap_or(s);
            s.chars()
                .next()
                .filter(|c| c.is_ascii_alphabetic() && s[1..].starts_with(':'))
        })
        .map(|c| c.to_ascii_uppercase())
        .ok_or_else(|| {
            ModelError::Other(format!(
                "thư mục journal {} phải nằm trên ổ cục bộ có chữ ổ",
                journal_dir.display()
            ))
        })?;
    // Ổ journal và ổ hồ sơ luôn có số chỗ trống (kể cả khi gắn kiểu thư mục, không có trong
    // `volumes()`): planner cộng bản sao lưu và hồ sơ mới vào hai ổ này.
    for dir in [journal_dir, profiles_dir.as_path()] {
        if let Ok(letter) = disk::volume_of(dir)
            && !free_bytes.contains_key(&letter)
        {
            free_bytes.insert(letter, disk::free_bytes_of(dir)?);
        }
    }
    // OneDrive (b): chỉ dò user đích được chọn có hồ sơ (đọc hive tốn công); lỗi → cảnh báo.
    let onedrive_folders = users
        .iter()
        .filter(|u| u.profile_dir.is_some() && accounts.iter().any(|a| same_account(&u.account, a)))
        .map(|u| {
            let r = profile::known_folders_in_onedrive(&u.sid).map_err(|e| e.to_string());
            (u.sid.clone(), r)
        })
        .collect();
    Ok(TargetMachine {
        info: system::machine_info()?,
        is_admin: privilege::is_elevated()?,
        users,
        free_bytes,
        program_files: env("ProgramFiles", r"C:\Program Files"),
        program_files_x86: env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        program_data: env("ProgramData", r"C:\ProgramData"),
        protected_drives: protected_drives(vols.iter().map(|v| v.letter)),
        journal_drive,
        profiles_dir: profiles_dir.to_string_lossy().into_owned(),
        onedrive_folders,
        setting_space: BTreeMap::new(),
    })
}

/// Đọc file đích cho planner (ADR 0009 mục 1): kích thước theo handle không đi qua liên kết
/// (R-P1-14), tiến trình đang giữ file bằng Restart Manager.
pub struct WinProbe;

impl DestProbe for WinProbe {
    fn size(&self, path: &Path) -> Result<Option<u64>, String> {
        let (root, rel) = nofollow::split_volume(path).map_err(|e| e.to_string())?;
        match nofollow::stat_beneath(&root, &rel).map_err(|e| e.to_string())? {
            None => Ok(None),
            Some(nofollow::Stat::File(m)) => Ok(Some(m.len())),
            Some(_) => Err(format!("{} không phải file thường", path.display())),
        }
    }

    fn locked_by(&self, paths: &[PathBuf]) -> Result<Vec<String>, String> {
        locks::locked_by(paths).map_err(|e| e.to_string())
    }
}

/// Hồ sơ trên máy thật (ADR 0009 mục 4): ProfileList, `CreateProfile`, `DeleteProfileW`. Tạo và
/// xóa cần admin.
pub struct WinProfiles;

impl ProfileOps for WinProfiles {
    /// Lỗi đọc ProfileList → `Err` (không coi là "chưa có").
    fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError> {
        match profile::profile_state(sid)? {
            None => Ok(None),
            Some(profile::ProfileEntry { path: Some(p) }) => Ok(Some(p)),
            Some(profile::ProfileEntry { path: None }) => Err(ModelError::Other(format!(
                "ProfileList có khóa của {} nhưng không ghi thư mục hồ sơ",
                sid.0
            ))),
        }
    }

    /// `name`: tên tài khoản, có thể kèm `MÁY\`; Windows đặt tên thư mục theo phần sau.
    fn create(&self, sid: &Sid, name: &str) -> Result<ProfileCreated, ModelError> {
        let name = name.rsplit('\\').next().unwrap_or(name);
        Ok(match profile::create_profile_ex(sid, name)? {
            profile::ProfileCreate::Created { path, dir_id } => {
                ProfileCreated::Created { path, dir_id }
            }
            profile::ProfileCreate::Existed { path } => ProfileCreated::Existed { path },
        })
    }

    fn delete(&self, sid: &Sid, path: &str, dir_id: &str) -> Result<(), ModelError> {
        Ok(profile::delete_profile(sid, path, dir_id)?)
    }
}

/// SID của user chạy tiến trình (test và cấu hình thử).
pub fn current_user() -> Result<(Sid, String), ModelError> {
    let sid = Sid(profile::current_user_sid()?);
    let dir = profile::profile_dir(&sid).unwrap_or_default();
    Ok((sid, dir))
}

/// Applier cài đặt của máy thật (R-P2-9, ADR 0010/0012), dùng chung cho `tos-cli` và agent: áp
/// mục theo `can_apply`, hoàn tác theo `name()` (các tên khác nhau). Applier phiên user (font của
/// user, hình nền, máy in, ổ mạng, VPN, Credential, chứng chỉ) tự kiểm phiên đúng user đích
/// (`common::require_session_user`); nơi gọi vẫn không đưa mục `RunContext::User` cho chúng khi
/// không chạy trong phiên đó (R-P2-11).
pub fn setting_appliers() -> Vec<Box<dyn tos_model::Applier>> {
    use tos_win::settings::{
        certificate, credential, drive, env, font, hosts, personalization, power, printer, proxy,
        regional, vpn, wifi,
    };
    vec![
        Box::new(wifi::WifiApplier),
        Box::new(env::EnvApplier::new()),
        Box::new(regional::RegionalApplier::new()),
        Box::new(power::PowerApplier::new()),
        Box::new(hosts::HostsApplier::new()),
        Box::new(proxy::ProxyApplier::new()),
        Box::new(font::FontApplier::new()),
        Box::new(personalization::PersonalizationApplier::new()),
        Box::new(printer::PrinterApplier::new()),
        Box::new(drive::DriveApplier::new()),
        Box::new(vpn::VpnApplier::new()),
        Box::new(credential::CredentialApplier::new()),
        Box::new(certificate::CertificateApplier::new()),
    ]
}

/// Điền `target.setting_space` cho các mục cài đặt có luồng đã chọn (ADR 0010 mục 5), trước
/// khi lập kế hoạch. Mục chưa ánh xạ được user thì bỏ (planner báo thiếu ánh xạ và cảnh báo chỗ).
pub fn fill_setting_space(
    target: &mut TargetMachine,
    manifest: &tos_model::Manifest,
    plan: &tos_model::Plan,
) {
    use tos_model::ItemKind;
    let mut out = BTreeMap::new();
    for item in &manifest.items {
        let ItemKind::Setting(s) = &item.kind else {
            continue;
        };
        if s.streams.is_empty() || !plan.selected.contains(&item.id) {
            continue;
        }
        let Some(sid) = crate::planner::target_sid_of(item, plan, target) else {
            continue;
        };
        let space =
            tos_win::settings::space::setting_space(item, sid.as_ref()).map_err(|e| e.to_string());
        out.insert(item.id, space);
    }
    target.setting_space = out;
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// Không cần admin: các thao tác `FsOps` thật trên thư mục tạm của chính user này.
    #[test]
    fn win_fs_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let (a, b, c) = (d.path().join("a"), d.path().join("b"), d.path().join("c"));
        fs::write(&a, "dữ liệu").unwrap();
        fs::write(format!("{}:ads", a.display()), "luồng phụ").unwrap();
        let ops = WinFs;
        let (me, _) = current_user().unwrap();
        let sddl = format!("O:{}D:P(A;;FA;;;{})", me.0, me.0);
        ops.write_meta(&a, Some(&sddl), 0x2 | 0x1).unwrap();
        let m = ops.read_meta(&a).unwrap();
        let got = m.sddl.clone().unwrap();
        assert!(got.starts_with(&format!("O:{}", me.0)), "{got}");
        assert!(got.contains(&format!("D:P(A;;FA;;;{})", me.0)), "{got}");
        assert_eq!(m.attributes & 0x3, 0x3);

        // copy_full ghi đè file giữ chỗ, giữ ADS + ACL + thuộc tính.
        fs::write(&b, "").unwrap();
        ops.copy_full(&a, &b).unwrap();
        assert_eq!(fs::read(&b).unwrap(), "dữ liệu".as_bytes());
        assert_eq!(
            fs::read(format!("{}:ads", b.display())).unwrap(),
            "luồng phụ".as_bytes()
        );
        assert_eq!(ops.read_meta(&b).unwrap(), m);

        assert!(ops.rename_no_replace(&a, &b).is_err());
        ops.rename_no_replace(&a, &c).unwrap();
        assert!(!a.exists() && c.exists());
        // `sddl = None`: giữ ACL cũ, chỉ đổi thuộc tính.
        ops.write_meta(&c, None, 0).unwrap();
        let m2 = ops.read_meta(&c).unwrap();
        assert_eq!(m2.sddl, m.sddl);
        assert_eq!(m2.attributes & 0x3, 0);
    }

    /// Cần admin: đặt chủ sở hữu là SID khác (SYSTEM) cần SeRestore; `copy_full` giữ nguyên nó.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator (SeRestorePrivilege)"]
    fn win_fs_sets_foreign_owner_as_admin() {
        privilege::enable_backup_restore().unwrap();
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        fs::write(&a, "x").unwrap();
        let ops = WinFs;
        // DACL không có admin: chỉ đọc/chép được nhờ SeBackup/SeRestore.
        ops.write_meta(&a, Some("O:SYD:P(A;;FA;;;SY)"), 0).unwrap();
        fs::write(&b, "").unwrap();
        ops.copy_full(&a, &b).unwrap();
        let m = ops.read_meta(&b).unwrap();
        assert!(m.sddl.as_deref().unwrap().starts_with("O:SY"), "{m:?}");
        assert_eq!(ops.read_meta(&a).unwrap().sddl, m.sddl);
    }

    /// Phần DACL của một chuỗi SDDL: (cờ sau `D:`, danh sách `(cờ ACE, quyền, SID)` của ACE cho phép).
    fn dacl(sddl: &str) -> (String, Vec<(String, String, String)>) {
        let d = &sddl[sddl.find("D:").expect(sddl) + 2..];
        let d = d.split("S:").next().unwrap();
        let flags = d[..d.find('(').unwrap_or(d.len())].to_string();
        let aces = d
            .split(['(', ')'])
            .filter(|s| !s.is_empty() && s.contains(';'))
            .map(|ace| {
                let f: Vec<&str> = ace.split(';').collect();
                assert_eq!(f[0], "A", "chỉ ACE cho phép: {sddl}");
                (f[1].to_string(), f[2].to_string(), f[5].to_string())
            })
            .collect();
        (flags, aces)
    }

    /// Mở journal thật (`FileJournal::resume` → `WinFs`), ghi một bước và giữ chỗ một bản sao lưu;
    /// trả SDDL của thư mục journal, `backup/`, `journal.jsonl`, file sao lưu, file có từ trước.
    fn open_real_journal(dir: &Path) -> [String; 5] {
        use tos_model::{Journal, JournalAction, JournalEntry};
        // Journal cũ (trước khi có DACL): file có sẵn kế thừa ACL của thư mục tạm.
        fs::create_dir_all(dir).unwrap();
        let old = dir.join("journal.finished.0.jsonl");
        fs::write(&old, "").unwrap();
        let mut j = crate::FileJournal::resume(dir).unwrap();
        j.record(JournalEntry {
            owner: "rec".into(),
            user: None,
            action: JournalAction::FileCreated { path: "a".into() },
        })
        .unwrap();
        let backup_file = j.reserve_backup().unwrap();
        drop(j);
        let read = |p: &Path| tos_win::walk::read_sddl(p).unwrap();
        [
            read(dir),
            read(&dir.join("backup")),
            read(&dir.join("journal.jsonl")),
            read(&backup_file),
            read(&old),
        ]
    }

    /// Kiểm SDDL của `open_real_journal`: hai thư mục được bảo vệ, file con kế thừa (`ID`), mọi
    /// ACE toàn quyền và chỉ cho đúng `sids`.
    fn assert_journal_dacl(sddls: &[String; 5], owner: &str, sids: &[&str]) {
        let mut want: Vec<&str> = sids.to_vec();
        want.sort();
        for (i, s) in sddls.iter().enumerate() {
            let (flags, aces) = dacl(s);
            let is_dir = i < 2;
            assert_eq!(flags.contains('P'), is_dir, "bảo vệ chỉ ở thư mục: {s}");
            let mut got: Vec<&str> = aces.iter().map(|(_, _, sid)| sid.as_str()).collect();
            got.sort();
            assert_eq!(got, want, "{s}");
            for (f, rights, _) in &aces {
                assert_eq!(rights, "FA", "{s}");
                if is_dir {
                    assert!(
                        f.contains("OI") && f.contains("CI"),
                        "kế thừa xuống con: {s}"
                    );
                } else {
                    assert_eq!(f, "ID", "file kế thừa: {s}");
                }
            }
        }
        assert!(sddls[0].starts_with(&format!("O:{owner}")), "{}", sddls[0]);
    }

    /// Không cần admin: chạy thường thì thư mục vẫn được bảo vệ (chặn user khác) nhưng giữ quyền cho
    /// chính user này; chạy admin (CI) thì chỉ BA + SY.
    #[test]
    fn win_fs_journal_dir_is_protected() {
        let d = tempfile::tempdir().unwrap();
        let sddls = open_real_journal(&d.path().join("journal"));
        if privilege::is_elevated().unwrap() {
            assert_journal_dacl(&sddls, "BA", &["BA", "SY"]);
        } else {
            let (me, _) = current_user().unwrap();
            assert_journal_dacl(&sddls, &me.0, &["BA", "SY", &me.0]);
        }
    }

    /// Không cần admin: `journal.jsonl` cài sẵn với DACL riêng được bảo vệ (khóa thư mục cha
    /// không đè được) → không mở journal, file giữ nguyên.
    #[test]
    fn win_fs_planted_protected_journal_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("journal");
        fs::create_dir_all(&dir).unwrap();
        let planted = dir.join("journal.jsonl");
        fs::write(&planted, "").unwrap();
        let (me, _) = current_user().unwrap();
        backup::set_sddl(&planted, &format!("D:P(A;;FA;;;{})", me.0)).unwrap();
        let err = crate::FileJournal::resume(&dir).err().unwrap().to_string();
        assert!(
            err.contains("mục lạ") && err.contains("journal.jsonl"),
            "{err}"
        );
        assert_eq!(fs::read(&planted).unwrap(), b"");
        let s = tos_win::walk::read_sddl(&planted).unwrap();
        assert!(
            s.contains(&format!("D:P(A;;FA;;;{})", me.0)),
            "không sửa ACL: {s}"
        );
    }

    /// Cần admin: thư mục journal và `backup/` chỉ Administrators + SYSTEM (ADR 0007 mục 5), chủ
    /// sở hữu Administrators; file trong đó (kể cả file có từ trước) kế thừa đúng hai ACE đó.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator"]
    fn win_fs_journal_dir_admin_only_as_admin() {
        assert!(privilege::is_elevated().unwrap(), "chạy bằng quyền admin");
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("journal");
        let sddls = open_real_journal(&dir);
        assert_journal_dacl(&sddls, "BA", &["BA", "SY"]);
        // Mở lại journal đã khóa vẫn được (admin có toàn quyền).
        assert_eq!(crate::FileJournal::resume(&dir).unwrap().entries().len(), 1);
    }

    /// Kích thước theo handle; liên kết ở giữa → lỗi; file đang mở bởi chính tiến trình này thì
    /// Restart Manager nêu tên nó.
    #[test]
    fn win_probe_sizes_and_locks() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        fs::write(&a, "12345").unwrap();
        assert_eq!(WinProbe.size(&a), Ok(Some(5)));
        assert_eq!(WinProbe.size(&d.path().join("khong")), Ok(None));
        assert!(WinProbe.size(d.path()).is_err(), "thư mục");
        let link = d.path().join("lk");
        let ok = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(d.path())
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        let e = WinProbe.size(&link.join("a.txt")).unwrap_err();
        assert!(e.contains("liên kết"), "{e}");

        assert_eq!(WinProbe.locked_by(std::slice::from_ref(&a)), Ok(vec![]));
        let _open = fs::File::open(&a).unwrap();
        let by = WinProbe.locked_by(std::slice::from_ref(&a)).unwrap();
        assert_eq!(by.len(), 1, "{by:?}");
    }

    /// Đọc ProfileList không cần admin: user đang chạy có hồ sơ, SID lạ thì không.
    #[test]
    fn win_profiles_find() {
        let (me, dir) = current_user().unwrap();
        let found = WinProfiles.find(&me).unwrap().unwrap();
        assert!(found.eq_ignore_ascii_case(&dir), "{found} / {dir}");
        assert_eq!(
            WinProfiles
                .find(&Sid("S-1-5-21-1-2-3-999999".into()))
                .unwrap(),
            None
        );
    }

    /// ADR 0009 mục 4 trên máy thật: tạo hồ sơ cho một tài khoản cục bộ chưa đăng nhập lần nào
    /// (tên trong `TOS_TEST_NEW_ACCOUNT`, người chạy tự tạo trên VM), ghi `ProfileCreated`, rồi
    /// hoàn tác xóa cả khóa ProfileList lẫn thư mục.
    #[test]
    #[ignore = "cần admin và một tài khoản chưa đăng nhập — gom vào lượt VM"]
    fn win_profiles_create_then_rollback_deletes() {
        let name = std::env::var("TOS_TEST_NEW_ACCOUNT").expect("TOS_TEST_NEW_ACCOUNT");
        let (sid, _) = profile::lookup_account_name(&name).unwrap();
        assert_eq!(
            WinProfiles.find(&sid).unwrap(),
            None,
            "tài khoản đã có hồ sơ"
        );
        let jdir = tempfile::tempdir().unwrap();
        let mut j = crate::FileJournal::resume(jdir.path()).unwrap();
        let dir = crate::create_profile_journaled(&WinProfiles, &mut j, &sid, &name).unwrap();
        assert!(Path::new(&dir).is_dir());
        assert!(matches!(
            j.entries(),
            [tos_model::JournalEntry {
                action: tos_model::JournalAction::ProfileCreated { .. },
                ..
            }]
        ));
        let fails = j
            .rollback(&[&crate::ProfileApplier::new(&WinProfiles)])
            .unwrap();
        assert!(fails.is_empty(), "{fails:?}");
        assert_eq!(WinProfiles.find(&sid).unwrap(), None);
        assert!(!Path::new(&dir).exists());
    }

    #[test]
    fn detects_this_machine() {
        let d = tempfile::tempdir().unwrap();
        let (_, dir) = current_user().unwrap();
        let me = std::env::var("USERNAME").unwrap();
        let t = detect_target(&[&me, "khong-co-tai-khoan-nay"], d.path()).unwrap();
        let mine: Vec<_> = t
            .users
            .iter()
            .filter(|u| same_account(&u.account, &me))
            .collect();
        assert_eq!(mine.len(), 1, "{:?}", t.users);
        assert_eq!(mine[0].profile_dir.as_deref(), Some(dir.as_str()));
        assert!(t.free_bytes.contains_key(&t.journal_drive));
        assert!(t.info.os_build > 0);
    }

    #[test]
    fn keep_awake_guard() {
        let _g = crate::AwakeGuard::new(&WinSleep).unwrap();
    }
}
