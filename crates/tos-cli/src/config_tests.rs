use super::*;

/// Thư mục tạm chứa các file cấu hình `(tên, nội dung)`.
fn files(list: &[(&str, &str)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (name, body) in list {
        std::fs::write(d.path().join(name), body).unwrap();
    }
    d
}

fn load_one(
    body: &str,
    role: Option<Role>,
    cli_unattended: bool,
) -> Result<RunConfig, ConfigError> {
    let d = files(&[("c.toml", body)]);
    load(&d.path().join("c.toml"), role, cli_unattended)
}

fn err(body: &str) -> ConfigError {
    match load_one(body, None, false) {
        Ok(_) => panic!("phải lỗi"),
        Err(e) => e,
    }
}

/// Thông báo không được chứa giá trị người dùng ghi (`secret`).
fn assert_no_value(e: &ConfigError, secret: &str) {
    let s = e.to_string();
    assert!(!s.contains(secret), "lộ giá trị: {s}");
}

fn templates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("templates")
}

#[test]
fn department_templates_parse_for_both_roles() {
    let ke_toan = templates().join("ke-toan.toml");
    let src = load(&ke_toan, Some(Role::Source), false).unwrap();
    assert!(src.unattended);
    assert!(src.report_dir.is_none(), "máy cũ không ghi báo cáo");
    match src.job {
        Job::Export { to, users, mode } => {
            assert_eq!(to, PathBuf::from(r"E:\TransferOS"));
            assert!(users.is_empty());
            assert_eq!(mode, ExportMode::default());
        }
        other => panic!("{other:?}"),
    }
    let dst = load(&ke_toan, Some(Role::Target), false).unwrap();
    assert_eq!(
        dst.report_dir,
        Some(PathBuf::from(r"C:\IT\bao-cao-chuyen-may"))
    );
    match dst.job {
        Job::Import {
            from,
            package,
            opts,
        } => {
            assert_eq!(from, PathBuf::from(r"E:\TransferOS"));
            assert!(package.is_none());
            assert_eq!(
                opts.on_conflict,
                ConflictPolicy::Skip,
                "mẫu ghi đè file nền"
            );
            assert!(opts.yes, "chạy không người: file cấu hình là sự đồng ý");
        }
        other => panic!("{other:?}"),
    }

    let ky_thuat = templates().join("ky-thuat.toml");
    match load(&ky_thuat, Some(Role::Source), false).unwrap().job {
        Job::Export { users, .. } => assert_eq!(users, ["kythuat"]),
        other => panic!("{other:?}"),
    }
    match load(&ky_thuat, Some(Role::Target), false).unwrap().job {
        Job::Import { opts, .. } => {
            assert_eq!(
                opts.maps,
                [("kythuat".to_string(), "kt.nguyen".to_string())]
            );
            assert_eq!(
                opts.on_conflict,
                ConflictPolicy::KeepBoth,
                "giữ của file nền"
            );
        }
        other => panic!("{other:?}"),
    }
    load(&templates().join("chung.toml"), Some(Role::Target), false).unwrap();
}

#[test]
fn base_merges_tables_and_top_wins() {
    let d = files(&[
        (
            "chung.toml",
            "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\n\
             [target.user_map]\nan = \"an.cu\"\nbinh = \"binh.moi\"\n",
        ),
        (
            "p.toml",
            "version = 1\nbase = \"chung.toml\"\nunattended = false\n[target]\nfrom = 'F:\\'\n\
             [target.user_map]\nan = \"an.moi\"\n",
        ),
    ]);
    let c = load(&d.path().join("p.toml"), None, false).unwrap();
    assert_eq!(c.role, Role::Target, "role lấy từ file nền");
    assert!(!c.unattended);
    match c.job {
        Job::Import { from, opts, .. } => {
            assert_eq!(from, PathBuf::from(r"F:\"));
            assert_eq!(
                opts.maps,
                [
                    ("an".to_string(), "an.moi".to_string()),
                    ("binh".to_string(), "binh.moi".to_string())
                ]
            );
            assert!(!opts.yes, "có người: vẫn hỏi trước khi chép");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn cli_flags_override_file() {
    let body = "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n\
                [target]\nmode = \"import\"\nfrom = 'E:\\'\n";
    let c = load_one(body, Some(Role::Target), true).unwrap();
    assert_eq!(c.role, Role::Target);
    assert!(c.unattended, "--non-interactive bật chạy không người");
    assert!(matches!(c.job, Job::Import { ref opts, .. } if opts.yes));
}

#[test]
fn unknown_key_reports_file_line_column_and_key() {
    let e = err(
        "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\non_conflit = \"skip-all\"\n",
    );
    assert_eq!(e.pos.map(|p| p.0), Some(5), "{e}");
    let s = e.to_string();
    assert!(s.contains("khóa lạ `target.on_conflit`"), "{s}");
    assert!(s.contains("c.toml"), "{s}");
    assert!(s.contains("dòng 5, cột 1"), "{s}");
    assert_no_value(&e, "skip-all");

    let e = err("version = 1\n[sourcee]\nmode = \"export\"\n");
    assert!(e.to_string().contains("khóa lạ `sourcee`"), "{e}");
}

#[test]
fn bad_enum_value_lists_allowed_values_without_echo() {
    let e = err(
        "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\n\
                 on_conflict = \"ghi-de-het\"\n",
    );
    let s = e.to_string();
    assert!(s.contains("`target.on_conflict`"), "{s}");
    assert!(s.contains("keep-both, overwrite, skip"), "{s}");
    assert_eq!(e.pos.map(|p| p.0), Some(6));
    assert_no_value(&e, "ghi-de-het");

    let e = err("version = 1\nrole = \"may-moi\"\n");
    assert!(e.to_string().contains("source, target"), "{e}");
    assert_no_value(&e, "may-moi");
}

#[test]
fn wrong_type_names_key_and_expected_kind_without_echo() {
    let e = err("version = 1\nunattended = \"co-chu\"\n");
    let s = e.to_string();
    assert!(
        s.contains("`unattended` sai kiểu; cần true hoặc false"),
        "{s}"
    );
    assert_no_value(&e, "co-chu");

    let e = err("version = 1\n[source]\nusers = \"nguyen-van-a\"\n");
    assert!(
        e.to_string()
            .contains("`source.users` sai kiểu; cần danh sách"),
        "{e}"
    );
    assert_no_value(&e, "nguyen-van-a");

    let e = err("version = 1\n[target]\nport = 99999\n");
    assert!(e.to_string().contains("`target.port`"), "{e}");
    assert_no_value(&e, "99999");
}

#[test]
fn syntax_error_has_position_and_no_library_text() {
    let e = err("version = 1\n[target\nmode = \"import\"\n");
    assert_eq!(e.pos.map(|p| p.0), Some(2), "{e}");
    let s = e.to_string();
    assert!(s.contains("sai cú pháp TOML"), "{s}");
    assert!(!s.contains("expected"), "không nối lỗi gốc: {s}");
}

#[test]
fn password_keys_are_refused_everywhere() {
    for body in [
        "version = 1\npassword = \"Bi-mat-123\"\n",
        "version = 1\n[package]\npassword = \"Bi-mat-123\"\n",
        "version = 1\n[source]\npassword = \"Bi-mat-123\"\n",
        "version = 1\n[target]\npassword = \"Bi-mat-123\"\n",
        "version = 1\n[report]\npassword = \"Bi-mat-123\"\n",
        "version = 1\n[transfer]\npassword = \"Bi-mat-123\"\n",
        // [cloud] bị bỏ qua ở máy cũ nhưng khóa mật khẩu trong đó vẫn bị từ chối.
        "version = 1\n[cloud]\npassword = \"Bi-mat-123\"\n",
    ] {
        let e = load_one(body, Some(Role::Source), false).expect_err("phải từ chối");
        let s = e.to_string();
        assert!(s.contains("không ghi mật khẩu trong file cấu hình"), "{s}");
        assert!(e.pos.is_some());
        assert_no_value(&e, "Bi-mat-123");
    }
}

#[test]
fn unsupported_options_are_refused_not_ignored() {
    let base = "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\n";
    // Khóa: dòng của giá trị (7); bảng: dòng tên bảng (6).
    for (extra, want, line) in [
        (
            "[apps]\ndefault = \"suggested\"\n",
            "chưa hỗ trợ bảng `[apps]`",
            6,
        ),
        (
            "[cloud]\nwait_minutes = 120\n",
            "chưa hỗ trợ bảng `[cloud]`",
            6,
        ),
    ] {
        let e = err(&format!("{base}{extra}"));
        assert!(e.to_string().contains(want), "{e}");
        assert_eq!(e.pos.map(|p| p.0), Some(line), "{e}");
    }
    // encrypt = false được; [cloud] trên máy cũ bỏ qua.
    load_one(&format!("{base}[package]\nencrypt = false\n"), None, false).unwrap();
    let src = "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n\
               [cloud]\nwait_minutes = 5\n";
    load_one(src, None, false).unwrap();
}

#[test]
fn unattended_network_is_refused() {
    let send = "version = 1\nrole = \"source\"\nunattended = true\n[source]\nmode = \"send\"\n\
                to = \"192.168.1.20:47820\"\n";
    assert!(err(send).to_string().contains("so mã ghép đôi"));
    let recv = "version = 1\nrole = \"target\"\n[target]\nmode = \"receive\"\n";
    let e = load_one(recv, None, true).err().unwrap();
    assert!(e.to_string().contains("so mã ghép đôi"), "{e}");
    // Có người: được.
    let c = load_one(recv, None, false).unwrap();
    assert!(matches!(
        c.job,
        Job::Receive {
            port: DEFAULT_PORT,
            ..
        }
    ));
    let send_ok = send.replace("unattended = true", "unattended = false");
    match load_one(&send_ok, None, false).unwrap().job {
        Job::Send { retry, resume, .. } => {
            assert_eq!(retry, Duration::from_secs(600));
            assert!(resume.is_none());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn version_role_and_required_keys() {
    assert!(
        err("role = \"source\"\n")
            .to_string()
            .contains("thiếu dòng `version = 1`")
    );
    let e = err("version = 2\nrole = \"source\"\n");
    assert!(e.to_string().contains("chỉ đọc `version = 1`"), "{e}");
    assert_eq!(e.pos.map(|p| p.0), Some(1));
    assert!(err("version = 1\n").to_string().contains("--role"));
    assert!(
        err("version = 1\nrole = \"source\"\n")
            .to_string()
            .contains("thiếu bảng `[source]`")
    );
    assert!(
        err("version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = \"  \"\n")
            .to_string()
            .contains("thiếu `source.to`")
    );
    let e = err(
        "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\npackage = \"..\\\\x\"\n",
    );
    assert!(
        e.to_string().contains("`target.package` không phải mã gói"),
        "{e}"
    );
    assert_no_value(&e, "..");
    let e = err(
        "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\nusers = [\"\"]\n",
    );
    assert!(e.to_string().contains("để trống"), "{e}");
}

#[test]
fn base_rules() {
    let d = files(&[
        (
            "a.toml",
            "version = 1\nbase = \"b.toml\"\nrole = \"source\"\n",
        ),
        ("b.toml", "version = 1\nbase = \"c.toml\"\n"),
    ]);
    let e = load(&d.path().join("a.toml"), None, false).err().unwrap();
    assert!(e.to_string().contains("chỉ một cấp"), "{e}");
    assert!(e.file.ends_with("b.toml"));

    let d = files(&[(
        "a.toml",
        "version = 1\nbase = \"khong-co.toml\"\nrole = \"source\"\n",
    )]);
    let e = load(&d.path().join("a.toml"), None, false).err().unwrap();
    assert!(e.to_string().contains("không tìm thấy file"), "{e}");
    assert!(e.file.ends_with("khong-co.toml"));

    // Lỗi trong file nền báo đúng file nền, đúng dòng.
    let d = files(&[
        (
            "a.toml",
            "version = 1\nbase = \"b.toml\"\nrole = \"source\"\n",
        ),
        ("b.toml", "version = 1\n\n[source]\nmodee = \"export\"\n"),
    ]);
    let e = load(&d.path().join("a.toml"), None, false).err().unwrap();
    assert!(e.file.ends_with("b.toml"));
    assert_eq!(e.pos.map(|p| p.0), Some(4));
    assert!(e.to_string().contains("`source.modee`"), "{e}");
}

#[test]
fn bom_and_missing_file() {
    let c = load_one(
        "\u{feff}version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n",
        None,
        false,
    );
    assert!(c.is_ok(), "Notepad thêm BOM vẫn đọc được");
    let d = tempfile::tempdir().unwrap();
    let e = load(&d.path().join("x.toml"), None, false).err().unwrap();
    assert!(e.to_string().contains("không tìm thấy file"), "{e}");
}

#[test]
fn line_col_counts_characters() {
    let s = "a = 1\nđường = 2\n";
    let off = s.find("= 2").unwrap();
    assert_eq!(line_col(s, off), (2, 7));
    assert_eq!(line_col(s, 0), (1, 1));
    assert_eq!(line_col(s, 10_000).0, 3);
}

#[test]
fn password_as_user_map_key_is_refused() {
    let e = load_one(
        "version = 1\n[target.user_map]\npassword = \"Bi-mat-123\"\n",
        Some(Role::Target),
        false,
    )
    .err()
    .unwrap();
    assert!(e.to_string().contains("không ghi mật khẩu"), "{e}");
    assert_no_value(&e, "Bi-mat-123");
}

/// `[package]` theo giá trị cuối từng khóa: file chính thắng file nền; mặc định mã hóa, không đòi gói mã hóa.
#[test]
fn package_keys_use_merged_values() {
    let job = "[target]\nmode = \"import\"\nfrom = 'E:\\'\n";
    let d = files(&[
        (
            "b.toml",
            "version = 1\n[package]\nencrypt = false\nrequire_encrypted = true\n",
        ),
        (
            "a.toml",
            &format!(
                "version = 1\nbase = \"b.toml\"\nrole = \"target\"\n{job}[package]\nencrypt = true\n\
                 password_file = 'mk.txt'\n"
            ),
        ),
        (
            "c.toml",
            &format!("version = 1\nbase = \"b.toml\"\nrole = \"target\"\n{job}"),
        ),
        ("d.toml", &format!("version = 1\nrole = \"target\"\n{job}")),
    ]);
    let a = load(&d.path().join("a.toml"), None, false).unwrap().package;
    assert_eq!(
        a,
        PackageOpts {
            encrypt: true,
            password_file: Some(d.path().join("mk.txt")),
            require_encrypted: true,
        }
    );
    let c = load(&d.path().join("c.toml"), None, false).unwrap().package;
    assert!(!c.encrypt && c.require_encrypted && c.password_file.is_none());
    let none = load(&d.path().join("d.toml"), None, false).unwrap().package;
    assert!(none.encrypt && !none.require_encrypted && none.password_file.is_none());
}

/// `password_file` tuyệt đối giữ nguyên; để trống hoặc đi cùng `encrypt = false` → lỗi có vị trí, không trích giá trị.
#[test]
fn password_file_rules() {
    let base = "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n";
    let ok = load_one(
        &format!("{base}[package]\npassword_file = 'C:\\IT\\mk.txt'\n"),
        None,
        false,
    )
    .unwrap();
    assert_eq!(
        ok.package.password_file,
        Some(PathBuf::from(r"C:\IT\mk.txt"))
    );
    for (extra, want) in [
        ("[package]\npassword_file = '  '\n", "để trống"),
        (
            "[package]\nencrypt = false\npassword_file = 'C:\\IT\\bi-mat.txt'\n",
            "không đi cùng `password_file`",
        ),
    ] {
        let e = err(&format!("{base}{extra}"));
        assert!(e.to_string().contains(want), "{e}");
        assert!(e.pos.is_some(), "{e}");
        assert_no_value(&e, "bi-mat");
    }
}

/// Khóa không thuộc chế độ đã chọn bị báo, không lặng lẽ bỏ qua.
#[test]
fn keys_of_other_mode_are_refused() {
    for (body, key) in [
        (
            "role = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\nretry_minutes = 5\n",
            "source.retry_minutes",
        ),
        (
            "role = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\nport = 5000\n",
            "target.port",
        ),
        (
            "role = \"target\"\n[target]\nmode = \"receive\"\npackage = \"0123456789abcdef0123456789abcdef\"\n",
            "target.package",
        ),
        (
            "role = \"target\"\n[target]\nmode = \"receive\"\nfrom = 'E:\\'\n",
            "target.from",
        ),
    ] {
        let e = err(&format!("version = 1\n{body}"));
        assert!(
            e.to_string().contains(&format!("`{key}` chỉ dùng với")),
            "{e}"
        );
    }
}

/// Tên user trong `user_map` là dữ liệu: lỗi kiểu chỉ nêu `target.user_map`.
#[test]
fn user_map_errors_do_not_print_user_names() {
    let e = err("version = 1\n[target.user_map]\nnguyen-van-a = 5\n");
    assert!(e.to_string().contains("`target.user_map`"), "{e}");
    assert_no_value(&e, "nguyen-van-a");
}

/// Danh sách giá trị được phép là cố định, không lấy từ giá trị người dùng ghi.
#[test]
fn allowed_values_do_not_come_from_input() {
    let e = err("version = 1\nrole = 'expected `BI_MAT`'\n");
    assert!(e.to_string().contains("source, target"), "{e}");
    assert_no_value(&e, "BI_MAT");
}

// ---- P6-3 (b): `[transfer] presync`/`base` (ADR 0016 mục 5, ADR 0017 mục 5) ----

const SEND: &str =
    "version = 1\nrole = \"source\"\n[source]\nmode = \"send\"\nto = \"10.0.0.5:47820\"\n";
const GOI: &str = "0123456789abcdef0123456789abcdef";

fn send_mode_of(c: RunConfig) -> SendMode {
    match c.job {
        Job::Send { mode, .. } => mode,
        j => panic!("{}", j.mode()),
    }
}

const EXPORT: &str = "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n";

fn export_mode_of(c: RunConfig) -> ExportMode {
    match c.job {
        Job::Export { mode, .. } => mode,
        j => panic!("{}", j.mode()),
    }
}

/// `[transfer]` với `mode = "export"` (P6-3 (a2)): `presync` dùng được; `base_dir` là thư mục gói nền (chỉ export);
/// bảng là một lựa chọn khi gộp file nền, `base_dir` cũng tính.
#[test]
fn transfer_keys_for_export() {
    assert_eq!(
        export_mode_of(load_one(EXPORT, None, false).unwrap()),
        ExportMode::default()
    );
    let m = export_mode_of(
        load_one(
            &format!("{EXPORT}[transfer]\npresync = true\n"),
            None,
            false,
        )
        .unwrap(),
    );
    assert_eq!(
        m,
        ExportMode {
            base_dir: None,
            presync: true
        }
    );
    let m = export_mode_of(
        load_one(
            &format!("{EXPORT}[transfer]\nbase_dir = 'E:\\{GOI}'\n"),
            None,
            false,
        )
        .unwrap(),
    );
    assert_eq!(
        m,
        ExportMode {
            base_dir: Some(PathBuf::from(format!(r"E:\{GOI}"))),
            presync: false
        }
    );
    // Rỗng = không có (như bỏ khóa).
    let m = export_mode_of(
        load_one(
            &format!("{EXPORT}[transfer]\nbase_dir = '  '\n"),
            None,
            false,
        )
        .unwrap(),
    );
    assert_eq!(m, ExportMode::default());
    // File nền `base_dir`, file chính `presync = true`: một lựa chọn, thành gửi trước (không phải cả hai).
    let d = files(&[
        (
            "chung.toml",
            &format!("version = 1\n[transfer]\nbase_dir = 'E:\\{GOI}'\n"),
        ),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{EXPORT}[transfer]\npresync = true\n"),
        ),
    ]);
    let m = export_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert_eq!(
        m,
        ExportMode {
            base_dir: None,
            presync: true
        }
    );
    // File chính chỉ có `[transfer]` rỗng: giữ bảng của file nền.
    let d = files(&[
        (
            "chung.toml",
            &format!("version = 1\n[transfer]\nbase_dir = 'E:\\{GOI}'\n"),
        ),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{EXPORT}[transfer]\n"),
        ),
    ]);
    let m = export_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert_eq!(m.base_dir, Some(PathBuf::from(format!(r"E:\{GOI}"))));
}

fn load_send(body: &str, cli: &SendMode) -> Result<RunConfig, ConfigError> {
    let d = files(&[("c.toml", body)]);
    load_with(&d.path().join("c.toml"), None, false, cli)
}

/// Hai khóa đọc đúng (cả qua file nền); mặc định là gửi thường.
#[test]
fn transfer_keys_are_read() {
    let none = send_mode_of(load_one(SEND, None, false).unwrap());
    assert_eq!((none.presync, none.base), (false, None));
    let p = send_mode_of(
        load_one(&format!("{SEND}[transfer]\npresync = true\n"), None, false).unwrap(),
    );
    assert_eq!((p.presync, p.base), (true, None));
    let b = send_mode_of(
        load_one(
            &format!("{SEND}[transfer]\nbase = \"{GOI}\"\n"),
            None,
            false,
        )
        .unwrap(),
    );
    assert_eq!((b.presync, b.base.as_deref()), (false, Some(GOI)));
    // File nền ghi `presync`, file chính ghi `presync = false`: file chính thắng từng khóa.
    let d = files(&[
        ("chung.toml", "version = 1\n[transfer]\npresync = true\n"),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{SEND}[transfer]\npresync = false\n"),
        ),
    ]);
    let m = send_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert!(!m.presync);
    // `[transfer]` là một lựa chọn (ghi chú của lead chính sau #172): file nền `presync = true`, file chính
    // `base = "X"` → gửi tăng dần trên X, không thành "cả hai cùng bật" (mã 2).
    let d = files(&[
        ("chung.toml", "version = 1\n[transfer]\npresync = true\n"),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{SEND}[transfer]\nbase = \"{GOI}\"\n"),
        ),
    ]);
    let m = send_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert_eq!((m.presync, m.base.as_deref()), (false, Some(GOI)));
    // Ngược lại: nền `base`, chính `presync = true` → gửi trước.
    let d = files(&[
        (
            "chung.toml",
            &format!("version = 1\n[transfer]\nbase = \"{GOI}\"\n"),
        ),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{SEND}[transfer]\npresync = true\n"),
        ),
    ]);
    let m = send_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert_eq!((m.presync, m.base), (true, None));
    // File chính có bảng `[transfer]` trống (không khóa): giữ bảng của file nền.
    let d = files(&[
        ("chung.toml", "version = 1\n[transfer]\npresync = true\n"),
        (
            "c.toml",
            &format!("base = \"chung.toml\"\n{SEND}[transfer]\n"),
        ),
    ]);
    let m = send_mode_of(load(&d.path().join("c.toml"), None, false).unwrap());
    assert!(m.presync);
    // Máy mới bỏ qua bảng dùng chung (như `[package].encrypt`).
    let t = "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\n[transfer]\npresync = true\n";
    assert!(load_one(t, None, false).is_ok());
}

/// Mọi ca lỗi: mã 2 (lỗi cấu hình), khi đọc cấu hình — trước khi nối mạng —, không trích giá trị.
#[test]
fn transfer_errors_are_config_errors() {
    for (body, want) in [
        (
            format!("{SEND}[transfer]\npresync = true\nbase = \"{GOI}\"\n"),
            "không dùng cùng nhau",
        ),
        (
            format!("{SEND}[transfer]\npresync = true\n[package]\nencrypt = false\n"),
            "chỉ dùng được với gói mã hóa",
        ),
        (
            format!("{SEND}[transfer]\nbase = \"{GOI}\"\n[package]\nencrypt = false\n"),
            "chỉ dùng được với gói mã hóa",
        ),
        (
            format!("{SEND}[transfer]\nbase = \"Bi mat/..\"\n"),
            "không phải mã gói hợp lệ",
        ),
        (
            format!(
                "{SEND}resume = \"{GOI}\"\n[transfer]\nbase = \"{}\"\n",
                GOI.to_uppercase()
            ),
            "không được trùng `source.resume`",
        ),
        (
            format!("{EXPORT}[transfer]\npresync = true\nbase_dir = 'E:\\{GOI}'\n"),
            "không dùng cùng nhau",
        ),
        (
            format!("{SEND}[transfer]\nbase_dir = 'E:\\{GOI}'\n"),
            "`transfer.base_dir` chỉ dùng với `mode = \"export\"`",
        ),
        (
            format!(
                "version = 1\nrole = \"source\"\n[source]\nmode = \"export\"\nto = 'E:\\'\n[transfer]\nbase = \"{GOI}\"\n"
            ),
            "`transfer.base` chỉ dùng với `mode = \"send\"`",
        ),
        (
            format!("{SEND}[transfer]\npresyn = true\n"),
            "transfer.presyn",
        ),
        // Chuỗi rỗng hay toàn khoảng trắng không được lặng lẽ thành gửi đầy đủ (Codex).
        (
            format!("{SEND}[transfer]\nbase = \"\"\n"),
            "không phải mã gói hợp lệ",
        ),
        (
            format!("{SEND}[transfer]\nbase = \"   \"\n"),
            "không phải mã gói hợp lệ",
        ),
        (
            format!("{SEND}[transfer]\npresync = true\nbase = \"\"\n"),
            "không dùng cùng nhau",
        ),
    ] {
        let e = load_one(&body, None, false).expect_err(&body);
        let s = e.to_string();
        assert!(s.contains(want), "{body}\n→ {s}");
        assert_no_value(&e, "Bi mat");
        assert_no_value(&e, &GOI.to_uppercase());
    }
}

/// Cờ `run --presync`/`--base` thắng cả bảng `[transfer]` (cặp là một lựa chọn), và được kiểm như khóa trong file.
#[test]
fn run_flags_override_transfer_table() {
    let file = format!("{SEND}[transfer]\npresync = true\n");
    let flag = SendMode {
        base: Some(GOI.into()),
        presync: false,
    };
    let m = send_mode_of(load_send(&file, &flag).unwrap());
    assert_eq!((m.presync, m.base.as_deref()), (false, Some(GOI)));
    let file = format!("{SEND}[transfer]\nbase = \"{GOI}\"\n");
    let flag = SendMode {
        base: None,
        presync: true,
    };
    let m = send_mode_of(load_send(&file, &flag).unwrap());
    assert_eq!((m.presync, m.base), (true, None));
    // Không có cờ: theo file.
    let m = send_mode_of(load_send(&file, &SendMode::default()).unwrap());
    assert_eq!(m.base.as_deref(), Some(GOI));

    let e = load_send(&format!("{SEND}[package]\nencrypt = false\n"), &flag).unwrap_err();
    assert!(
        e.to_string()
            .contains("`--presync` và `--base` chỉ dùng được với gói mã hóa"),
        "{e}"
    );
    // `run --presync` dùng được với export (ADR 0017 mục 5); `--base` là mã gói nền trên máy mới, chỉ cho send.
    let base_flag = SendMode {
        base: Some(GOI.into()),
        presync: false,
    };
    let e = load_send(EXPORT, &base_flag).unwrap_err();
    assert!(
        e.to_string()
            .contains("`--base` chỉ dùng với `mode = \"send\"`"),
        "{e}"
    );
    let presync = SendMode {
        base: None,
        presync: true,
    };
    let file = format!("{EXPORT}[transfer]\nbase_dir = 'E:\\{GOI}'\n");
    assert_eq!(
        export_mode_of(load_send(&file, &presync).unwrap()),
        ExportMode {
            base_dir: None,
            presync: true
        },
        "cờ thay cả bảng, kể cả base_dir"
    );
    let target = "version = 1\nrole = \"target\"\n[target]\nmode = \"import\"\nfrom = 'E:\\'\n";
    let e = load_send(target, &flag).unwrap_err();
    assert!(e.to_string().contains("chỉ dùng ở máy cũ"), "{e}");
}
