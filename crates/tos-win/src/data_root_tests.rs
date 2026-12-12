//! Test không cần admin của [`super`] (CP-7): mẫu là chủ sở hữu = user chạy test. Ca cần admin (chủ sở hữu BA, owner
//! lạ đặt bằng SeRestore) nằm ở `tos-core/src/win.rs` (`win_fs_data_root_*`).

use super::*;
use crate::TempDir;
use crate::walk::tests::junction;
use std::fs;

const ADMIN_OK: &str = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";

fn admin() -> Policy {
    Policy::admin().unwrap()
}

fn me() -> String {
    crate::profile::current_user_sid().unwrap()
}

/// Mẫu không cần admin: chủ sở hữu và ACE cho user chạy test, cùng SYSTEM.
fn mine() -> Policy {
    let me = me();
    Policy::custom(
        &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
        &[me.as_str()],
    )
}

fn untrusted<T: std::fmt::Debug>(r: Result<T>) -> bool {
    matches!(r, Err(WinError::DataDirUntrusted))
}

fn empty(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

// ---- so mẫu SD (chuỗi SDDL) ----

#[test]
fn sd_matches_admin_policy() {
    for ok in [
        ADMIN_OK,
        "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        // `AI`/`AR` (SetSecurityInfo của protect_dir) không cấp thêm quyền.
        "O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        "O:BAD:PARAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        "O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
    ] {
        assert!(sd_matches(ok, &admin()), "{ok}");
    }
}

#[test]
fn sd_matches_rejects_each_deviation() {
    for (why, bad) in [
        (
            "chủ sở hữu là user",
            "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        (
            "chủ sở hữu CREATOR OWNER",
            "O:COD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        ("bỏ cờ bảo vệ", "O:BAD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
        (
            "chỉ AI, không P",
            "O:BAD:AI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        ("DACL NULL", "O:BAD:NO_ACCESS_CONTROL"),
        ("DACL rỗng", "O:BAD:P"),
        (
            "thêm ACE Users",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)",
        ),
        (
            "Users ghi",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;CI;0x100116;;;BU)",
        ),
        ("ACE kế thừa", "O:BAD:P(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)"),
        (
            "một ACE kế thừa thêm",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIID;FA;;;BU)",
        ),
        (
            "deny BA",
            "O:BAD:P(D;OICI;FA;;;BA)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        (
            "deny SID lạ",
            "O:BAD:P(D;OICI;FA;;;WD)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        (
            "CREATOR OWNER",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;FA;;;CO)",
        ),
        (
            "OWNER RIGHTS",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)",
        ),
        ("IO", "O:BAD:P(A;OICIIO;FA;;;BA)(A;OICI;FA;;;SY)"),
        ("NP", "O:BAD:P(A;OICINP;FA;;;BA)(A;OICI;FA;;;SY)"),
        ("thiếu OI", "O:BAD:P(A;CI;FA;;;BA)(A;OICI;FA;;;SY)"),
        ("thiếu SY", "O:BAD:P(A;OICI;FA;;;BA)"),
        (
            "ACE trùng",
            "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
        (
            "mask khác FA",
            "O:BAD:P(A;OICI;0x1301bf;;;BA)(A;OICI;FA;;;SY)",
        ),
        ("không có chủ sở hữu", "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
        ("ngoặc hỏng", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY"),
        ("rác sau ACE", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)x"),
    ] {
        assert!(!sd_matches(bad, &admin()), "{why}: {bad}");
    }
}

#[test]
fn admin_sddl_is_the_policy() {
    // Gốc do `create_child_secure` tạo, journal qua `backup::protect_dir`, `staging`/`logs` qua `set_protected`
    // đều dùng đúng SDDL này: khớp mẫu.
    assert_eq!(ADMIN_ONLY_DIR_SDDL, ADMIN_OK);
    assert!(sd_matches(ADMIN_ONLY_DIR_SDDL, &admin()));
}

/// Bản phát hành (`allow_user_policy = false`): không admin → lỗi, không dựng mẫu user. Admin → mẫu chỉ admin dù cờ
/// thế nào; test/debug không admin → mẫu user.
#[test]
fn policy_by_token_and_build() {
    assert!(matches!(
        Policy::select(false, false),
        Err(WinError::NotElevated)
    ));
    for allow in [false, true] {
        let p = Policy::select(true, allow).unwrap();
        assert_eq!(p.sddl, ADMIN_ONLY_DIR_SDDL);
        assert_eq!(p.owners, ["BA", "SY"]);
    }
    let p = Policy::select(false, true).unwrap();
    assert_eq!(p.owners, [canonical_owner(&me()).unwrap()]);
}

/// Mẫu viết bằng chuỗi SID đầy đủ được chuẩn hóa như Windows in SD đọc từ thư mục: SID có bí danh thành bí danh
/// (CI chạy bằng Administrator dựng sẵn RID 500, Windows in `LA` chứ không in chuỗi SID).
#[test]
fn policy_is_canonical_like_sd_read_back() {
    assert_eq!(canonical_owner("S-1-5-32-544").unwrap(), "BA");
    assert_eq!(canonical_owner("S-1-5-18").unwrap(), "SY");
    assert_eq!(
        canonical_sddl("O:S-1-5-32-544D:P(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;FA;;;S-1-5-18)")
            .unwrap(),
        ADMIN_OK
    );
    let p = Policy::custom(
        "O:S-1-5-32-544D:P(A;OICI;FA;;;S-1-5-32-544)(A;OICI;FA;;;S-1-5-18)",
        &["S-1-5-32-544", "S-1-5-18"],
    );
    assert!(sd_matches(ADMIN_OK, &p));
    // Administrator dựng sẵn (RID 500) của miền tài khoản của user đang chạy: mẫu viết bằng chuỗi SID khớp SD đọc ra
    // (dù Windows in bí danh `LA` hay chuỗi SID).
    let me = me();
    let rid500 = format!("{}-500", &me[..me.rfind('-').unwrap()]);
    let p = Policy::custom(&format!("O:{rid500}D:P(A;OICI;FA;;;{rid500})"), &[&rid500]);
    let read = canonical_sddl(&format!("O:{rid500}D:PAI(A;OICI;FA;;;{rid500})")).unwrap();
    assert!(sd_matches(&read, &p), "{read}");
}

/// Chuẩn hóa không làm SID khác thành khớp: SID khác ở dạng chuỗi dài vẫn bị từ chối, bí danh khác vẫn bị từ chối.
#[test]
fn canonical_policy_still_refuses_other_sids() {
    let me = me();
    let domain = &me[..me.rfind('-').unwrap()];
    let rid500 = format!("{domain}-500");
    let p = Policy::custom(&format!("O:{rid500}D:P(A;OICI;FA;;;{rid500})"), &[&rid500]);
    // RID cố định, chắc chắn khác 500 trên mọi máy (không dùng SID user: runner CI chạy bằng chính RID 500).
    for other in ["501", "503", "1099"].map(|rid| format!("{domain}-{rid}")) {
        // Chủ sở hữu và ACE đều là SID khác.
        let read = canonical_sddl(&format!("O:{other}D:PAI(A;OICI;FA;;;{other})")).unwrap();
        assert!(!sd_matches(&read, &p), "{read}");
        // Chỉ chủ sở hữu khác.
        let read = canonical_sddl(&format!("O:{other}D:PAI(A;OICI;FA;;;{rid500})")).unwrap();
        assert!(!sd_matches(&read, &p), "{read}");
        // Chỉ ACE khác.
        let read = canonical_sddl(&format!("O:{rid500}D:PAI(A;OICI;FA;;;{other})")).unwrap();
        assert!(!sd_matches(&read, &p), "{read}");
    }
    // SD đọc ra chủ sở hữu `BA`, mẫu chỉ nhận `S-1-5-18` (`SY`).
    let p = Policy::custom(
        "O:S-1-5-18D:P(A;OICI;FA;;;S-1-5-32-544)(A;OICI;FA;;;S-1-5-18)",
        &["S-1-5-18"],
    );
    assert!(!sd_matches(ADMIN_OK, &p), "{ADMIN_OK}");
}

/// Fail-closed: SDDL mẫu hay chủ sở hữu không chuẩn hóa được → lỗi, không có `Policy`. `open_with` chỉ nhận `&Policy`
/// nên không có nhánh nào chạy với mẫu lỗi hay coi là khớp.
#[test]
fn bad_policy_is_an_error_not_a_match() {
    for sddl in [
        "O:XXD:P(A;;FA;;;BA)",
        "O:BAD:P(A;;FA;;;S-1-X)",
        "không phải SDDL",
    ] {
        assert!(canonical_sddl(sddl).is_err(), "{sddl}");
        assert!(Policy::new(sddl, &["BA"]).is_err(), "{sddl}");
    }
    for owner in ["XX", "S-1-X", "S-1-5-21-abc", ""] {
        assert!(canonical_owner(owner).is_err(), "{owner:?}");
        assert!(Policy::new(ADMIN_OK, &[owner]).is_err(), "{owner:?}");
    }
    assert!(Policy::new(ADMIN_OK, &["BA", "S-1-X"]).is_err());
}

#[test]
fn not_elevated_policy_matches_tos_core_protect_dir() {
    // `WinFs::protect_dir` không admin (tos-core) đặt đúng SDDL này lên `journal`: lần mở sau vẫn khớp.
    let me = me();
    let p = Policy::user().unwrap();
    assert_eq!(
        p.sddl,
        canonical_sddl(&format!(
            "O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})"
        ))
        .unwrap()
    );
    // SD đọc từ thư mục luôn ở dạng chuẩn (`sddl_of`).
    let read = canonical_sddl(&format!(
        "O:{me}D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})"
    ))
    .unwrap();
    assert!(sd_matches(&read, &p), "{read}");
}

// ---- trên thư mục thật (không admin) ----

#[test]
fn creates_root_and_children_with_policy_sd_at_creation() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    open_with(&data, &tmp.0, &mine()).unwrap();
    for dir in std::iter::once(data.clone()).chain(DATA_CHILDREN.iter().map(|c| data.join(c))) {
        let sddl = sddl_of(&open_read_control(&dir)).unwrap();
        assert!(sd_matches(&sddl, &mine()), "{}: {sddl}", dir.display());
        assert!(
            !sddl.contains("ID;"),
            "ACE kế thừa ở {}: {sddl}",
            dir.display()
        );
    }
    // Gọi lại: không đổi gì, vẫn đạt.
    let before = sddl_of(&open_read_control(&data)).unwrap();
    open_with(&data, &tmp.0, &mine()).unwrap();
    assert_eq!(sddl_of(&open_read_control(&data)).unwrap(), before);
}

/// Mở chính liên kết (không đi theo) để đọc SD của nó.
fn open_link_read_control(link: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL.0)
        .share_mode(SHARE_ALL)
        .custom_flags(crate::walk::OPEN_FLAGS)
        .open(link)
        .unwrap()
}

fn open_read_control(dir: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(dir)
        .unwrap()
}

#[test]
fn existing_root_with_inherited_acl_is_refused_untouched() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    fs::create_dir(&data).unwrap(); // như bản cũ: create_dir_all, ACL kế thừa
    let before = sddl_of(&open_read_control(&data)).unwrap();
    assert!(untrusted(open_with(&data, &tmp.0, &mine())));
    assert_eq!(sddl_of(&open_read_control(&data)).unwrap(), before);
    assert!(empty(&data), "không tạo mục con trong gốc bị từ chối");
}

#[test]
fn existing_root_with_extra_ace_is_refused_untouched() {
    let me = me();
    // Gắn SD ngay lúc tạo (như bản thật), lệch mẫu: thêm ACE Users (đọc, hay ghi). Gốc không bảo vệ mang ACE kế thừa:
    // `existing_root_with_inherited_acl_is_refused_untouched`; lệch từng kiểu trên chuỗi SDDL (kể cả chỉ bỏ `P`, thứ
    // mà tạo thư mục với DACL tường minh không cho ra): `sd_matches_rejects_each_deviation`.
    for sddl in [
        format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"),
        format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;CI;0x100116;;;BU)"),
    ] {
        let tmp = TempDir::new("tos-test-dataroot").unwrap();
        let data = tmp.0.join(DATA_DIR_NAME);
        let parent = open_beneath(
            &split_volume(&tmp.0).unwrap().0,
            &split_volume(&tmp.0).unwrap().1,
            Open::Dir,
            FILE_ADD_SUBDIRECTORY.0,
            SHARE_ALL,
        )
        .unwrap();
        drop(
            create_child_secure(
                &parent,
                OsStr::new(DATA_DIR_NAME),
                New::Dir,
                0,
                SHARE_ALL,
                &sddl,
            )
            .unwrap(),
        );
        let before = sddl_of(&open_read_control(&data)).unwrap();
        assert!(
            untrusted(open_with(&data, &tmp.0, &mine())),
            "{sddl} → {before}"
        );
        assert!(empty(&data));
        assert_eq!(
            sddl_of(&open_read_control(&data)).unwrap(),
            before,
            "không sửa SD"
        );
    }
}

#[test]
fn child_with_inherited_acl_is_refused() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    open_with(&data, &tmp.0, &mine()).unwrap();
    // Mục con tạo theo đường dẫn mang ACE kế thừa (`ID`) từ gốc: không phải SD ta gắn lúc tạo.
    fs::remove_dir(data.join("reports")).unwrap();
    fs::create_dir(data.join("reports")).unwrap();
    assert!(untrusted(open_with(&data, &tmp.0, &mine())));
}

#[test]
fn root_junction_is_refused_and_nothing_created_at_target() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let target = tmp.0.join("dich");
    fs::create_dir(&target).unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    junction(&data, &target);
    assert!(untrusted(open_with(&data, &tmp.0, &mine())));
    assert!(empty(&target));
}

#[test]
fn child_junction_is_refused_even_in_good_root() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let target = tmp.0.join("dich");
    fs::create_dir(&target).unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    open_with(&data, &tmp.0, &mine()).unwrap();
    fs::remove_dir(data.join("incoming")).unwrap();
    junction(&data.join("incoming"), &target);
    // SD của chính junction (không phải của đích) khớp mẫu: vẫn bị từ chối vì là liên kết.
    let policy = mine();
    crate::backup::set_sddl(&data.join("incoming"), &policy.sddl).unwrap();
    let link_sd = sddl_of(&open_link_read_control(&data.join("incoming"))).unwrap();
    assert!(sd_matches(&link_sd, &policy), "{link_sd}");
    assert!(untrusted(open_with(&data, &tmp.0, &policy)));
    assert!(empty(&target), "không tạo gì ở đích junction");
    assert!(
        data.join("incoming").symlink_metadata().is_ok(),
        "junction vẫn còn"
    );
}

#[test]
fn child_that_is_a_file_is_refused() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    open_with(&data, &tmp.0, &mine()).unwrap();
    fs::remove_dir(data.join("logs")).unwrap();
    fs::write(data.join("logs"), b"x").unwrap();
    assert!(untrusted(open_with(&data, &tmp.0, &mine())));
}

#[test]
fn unknown_names_in_root_are_left_alone() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let data = tmp.0.join(DATA_DIR_NAME);
    open_with(&data, &tmp.0, &mine()).unwrap();
    fs::write(data.join("la.txt"), b"x").unwrap();
    open_with(&data, &tmp.0, &mine()).unwrap();
    assert_eq!(fs::read(data.join("la.txt")).unwrap(), b"x");
}

#[test]
fn parent_must_be_the_trusted_directory() {
    let tmp = TempDir::new("tos-test-dataroot").unwrap();
    let trusted = tmp.0.join("ProgramData");
    let other = tmp.0.join("khac");
    fs::create_dir(&trusted).unwrap();
    fs::create_dir(&other).unwrap();
    // Cha khác thư mục tin cậy (cùng tên cuối cũng vậy): lỗi, không tạo gì.
    let r = open_with(&other.join(DATA_DIR_NAME), &trusted, &mine());
    assert!(matches!(r, Err(WinError::Invalid(_))), "{r:?}");
    assert!(empty(&other));
    // Cha là junction trỏ tới chính thư mục tin cậy: không đi theo liên kết → lỗi, không tạo gì.
    let link = tmp.0.join("lien-ket");
    junction(&link, &trusted);
    assert!(open_with(&link.join(DATA_DIR_NAME), &trusted, &mine()).is_err());
    assert!(empty(&trusted));
    // Cha chưa có: không tạo cấp nào.
    let missing = tmp.0.join("chua-co");
    assert!(open_with(&missing.join(DATA_DIR_NAME), &missing, &mine()).is_err());
    assert!(!missing.exists());
}

#[test]
fn relative_or_nameless_data_dir_is_refused() {
    assert!(open_data_root(Path::new(r"TransferOS")).is_err());
    assert!(open_data_root(Path::new(r"C:\")).is_err());
}

#[test]
fn program_data_is_the_known_folder() {
    let p = program_data_dir().unwrap();
    assert!(p.is_absolute(), "{}", p.display());
    assert_eq!(default_data_dir().unwrap(), p.join(DATA_DIR_NAME));
}

#[test]
fn release_ignores_other_parents() {
    let pd = Path::new(r"C:\ProgramData");
    assert_eq!(trusted_parent(Path::new(r"c:\programdata\"), pd), pd);
    let other = Path::new(r"D:\tam");
    let want = if cfg!(debug_assertions) { other } else { pd };
    assert_eq!(trusted_parent(other, pd), want);
}
