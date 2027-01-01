//! ADR 0011 mục 1–2: `Manifest::narrowed` (manifest gói gửi đi theo lựa chọn máy nguồn), `data_bytes`.

use tos_model::*;

const PKG: &str = "7c1e0a52d9f04b1c";

fn item(id: u64, kind: ItemKind) -> Item {
    Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    }
}

fn dir(id: u64, root: PathRoot, rel: &str) -> Item {
    item(
        id,
        ItemKind::Directory(DirItem {
            path: LogicalPath::new(root, rel).unwrap(),
            attributes: 0,
            sddl: None,
        }),
    )
}

fn file(id: u64, rel: &str, size: u64, ads: &[u64]) -> Item {
    item(
        id,
        ItemKind::File(FileItem {
            path: LogicalPath::new(PathRoot::ProgramData, rel).unwrap(),
            size,
            attributes: 0,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: ads
                .iter()
                .enumerate()
                .map(|(i, &size)| AltStream {
                    name: format!("s{i}"),
                    size,
                })
                .collect(),
            blake3: None,
        }),
    )
}

fn setting(id: u64, streams: &[u64]) -> Item {
    item(
        id,
        ItemKind::Setting(SettingItem {
            kind: SettingKind::Font,
            name: format!("font {id}"),
            payload: serde_json::json!({}),
            streams: streams
                .iter()
                .enumerate()
                .map(|(i, &size)| SettingStream {
                    name: format!("s{i}"),
                    size,
                    source: LogicalPath::new(
                        PathRoot::Drive('C'),
                        format!(r"Windows\Fonts\{i}.ttf"),
                    )
                    .unwrap(),
                })
                .collect(),
        }),
    )
}

fn app(id: u64, components: &[u64], winget: Option<&str>, strategy: AppStrategy) -> AppRecord {
    AppRecord {
        runtimes: Default::default(),
        main_exe: Default::default(),
        install_tree: Default::default(),
        id: AppId(id),
        name: format!("App {id}"),
        version: None,
        publisher: None,
        install_dir: None,
        sources: vec![],
        winget_id: winget.map(Into::into),
        tier: Tier::Green,
        reasons: vec![],
        strategy,
        components: components.iter().map(|&i| ItemId(i)).collect(),
        scope: None,
        arch: None,
        winget_match: None,
        rule: None,
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
    }
}

fn manifest() -> Manifest {
    Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: PKG.into(),
        created_unix: 1_765_000_000,
        source: MachineInfo {
            hostname: "MAY-CU".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1001".into()),
            account: r"MAY-CU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items: vec![
            dir(0, PathRoot::ProgramData, "A"),
            dir(1, PathRoot::ProgramData, r"A\B"),
            file(2, r"a\b\x.txt", 10, &[3]), // cha khác hoa thường vẫn nhận ra
            dir(3, PathRoot::ProgramData, r"A\C"), // anh em: không tự thêm
            file(4, "y.txt", 5, &[]),
            dir(5, PathRoot::ProgramFiles, "A"), // khác gốc: không tự thêm
            setting(6, &[7, 0]),
            dir(7, PathRoot::ProgramData, ""), // chính gốc: cha của mọi mục cùng gốc
            dir(8, PathRoot::ProgramData, "AB"), // tiền tố chữ, không phải thư mục cha
        ],
        apps: vec![
            app(1, &[2, 3], None, AppStrategy::CopyWhole),
            app(2, &[4], Some("Vendor.App2"), AppStrategy::CopyWhole),
            app(3, &[], None, AppStrategy::ManualOnly),
            app(4, &[6], None, AppStrategy::ManualOnly),
        ],
    }
}

fn plan(selected: &[u64], apps: &[(u64, AppStrategy)]) -> Plan {
    Plan {
        package_id: PKG.into(),
        selected: selected.iter().map(|&i| ItemId(i)).collect(),
        user_map: vec![],
        apps: apps
            .iter()
            .map(|&(id, strategy)| AppChoice {
                launch_check: true,
                app: AppId(id),
                strategy,
            })
            .collect(),
        on_conflict: ConflictPolicy::KeepBoth,
    }
}

fn ids(m: &Manifest) -> Vec<u64> {
    m.items.iter().map(|i| i.id.0).collect()
}

#[test]
fn keeps_selected_items_and_their_parent_directories_in_order() {
    let m = manifest();
    // Thứ tự trong plan không quan trọng: giữ thứ tự manifest.
    let n = m.narrowed(&plan(&[6, 2], &[])).unwrap();
    assert_eq!(ids(&n), [0, 1, 2, 6, 7]);

    // Chọn một thư mục: thêm cha của nó, không thêm con hay anh em.
    let n = m.narrowed(&plan(&[1], &[])).unwrap();
    assert_eq!(ids(&n), [0, 1, 7]);

    // Mục không có đường dẫn (cài đặt) không kéo thư mục nào.
    let n = m.narrowed(&plan(&[6], &[])).unwrap();
    assert_eq!(ids(&n), [6]);

    let n = m.narrowed(&plan(&[], &[])).unwrap();
    assert!(n.items.is_empty() && n.apps.is_empty());
}

#[test]
fn apps_follow_the_choice_and_components_follow_items() {
    let m = manifest();
    let n = m
        .narrowed(&plan(
            &[2, 4],
            &[
                (1, AppStrategy::CopyWhole),
                (2, AppStrategy::Reinstall),
                (3, AppStrategy::Skip),
            ],
        ))
        .unwrap();
    let got: Vec<_> = n
        .apps
        .iter()
        .map(|a| {
            (
                a.id.0,
                a.strategy,
                a.components.iter().map(|c| c.0).collect::<Vec<_>>(),
            )
        })
        .collect();
    // App 3 `Skip` và app 4 không được chọn: bỏ. Thành phần 3 (không chọn) bị lọc khỏi app 1.
    assert_eq!(
        got,
        [
            (1, AppStrategy::CopyWhole, vec![2]),
            (2, AppStrategy::Reinstall, vec![4]),
        ]
    );
    // Dữ liệu đi theo `selected`: mục 4 vẫn ở đó dù app 2 chỉ cài lại.
    assert!(ids(&n).contains(&4));
}

#[test]
fn keeps_header_users_and_version() {
    let m = manifest();
    let n = m.narrowed(&plan(&[4], &[])).unwrap();
    assert_eq!(n.schema_version, m.schema_version);
    assert_eq!(n.package_id, m.package_id);
    assert_eq!(n.created_unix, m.created_unix);
    assert_eq!(n.source, m.source);
    assert_eq!(
        n.users, m.users,
        "giữ mọi user: SID còn được nhắc ở SDDL, HKCU…"
    );
}

#[test]
fn rejects_choices_that_are_not_from_this_scan() {
    let m = manifest();
    let cases = [
        ("khác mã gói", {
            let mut p = plan(&[2], &[]);
            p.package_id = "0000000000000000".into();
            p
        }),
        ("mục lạ", plan(&[99], &[])),
        ("mục trùng", plan(&[2, 2], &[])),
        ("ứng dụng lạ", plan(&[], &[(99, AppStrategy::CopyWhole)])),
        (
            "ứng dụng trùng",
            plan(&[], &[(1, AppStrategy::CopyWhole), (1, AppStrategy::Skip)]),
        ),
        (
            "cài lại không có winget",
            plan(&[], &[(1, AppStrategy::Reinstall)]),
        ),
    ];
    for (what, p) in cases {
        assert!(m.narrowed(&p).is_err(), "{what}");
    }
}

#[test]
fn data_bytes_counts_files_ads_and_setting_streams() {
    let m = manifest();
    // 10 + 3 (file 2) + 5 (file 4) + 7 + 0 (cài đặt 6); thư mục 0.
    assert_eq!(m.data_bytes(), 25);
    assert_eq!(m.narrowed(&plan(&[2], &[])).unwrap().data_bytes(), 13);
    let mut huge = manifest();
    huge.items = vec![file(0, "a", u64::MAX, &[1]), file(1, "b", 1, &[])];
    assert_eq!(huge.data_bytes(), u64::MAX, "không tràn số");
}

// ---- ADR 0014 mục 8 bước 3: máy nguồn từ chối xuất app chép nguyên khối thiếu mục trong cây cài ----

/// App 5 "App 5" (`ProgramFiles\Acme`): thư mục 10 (chính thư mục cài), exe 11, tệp nhạy cảm 12, thư
/// mục con 13. Mục 14 nằm ngoài cây (`ProgramFiles\AcmeData`, tiền tố chữ).
fn tree_manifest() -> Manifest {
    let pf = |id, rel: &str, is_dir: bool| {
        let path = LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap();
        item(
            id,
            if is_dir {
                ItemKind::Directory(DirItem {
                    path,
                    attributes: 0x10,
                    sddl: None,
                })
            } else {
                ItemKind::File(FileItem {
                    path,
                    size: 1,
                    attributes: 0x20,
                    created_ft: 0,
                    modified_ft: 0,
                    sddl: None,
                    alt_streams: vec![],
                    blake3: None,
                })
            },
        )
    };
    let mut m = manifest();
    m.items = vec![
        pf(10, "Acme", true),
        pf(11, r"Acme\app.exe", false),
        pf(12, r"Acme\license.key", false),
        pf(13, r"Acme\sub", true),
        pf(14, r"AcmeData\x.dat", false),
    ];
    let mut a = app(
        5,
        &[10, 11, 12, 13],
        Some("Acme.App"),
        AppStrategy::CopyWhole,
    );
    a.install_dir = Some(LogicalPath::new(PathRoot::ProgramFiles, "Acme").unwrap());
    a.sensitive = vec![ItemId(12)];
    a.install_tree = InstallTree { files: 2, dirs: 2 };
    m.apps = vec![a];
    m
}

fn tree_error(m: &Manifest, selected: &[u64], strategy: AppStrategy) -> Option<String> {
    match m.narrowed(&plan(selected, &[(5, strategy)])) {
        Ok(_) => None,
        Err(ModelError::Other(why)) => Some(why),
        Err(e) => panic!("{e:?}"),
    }
}

/// Đủ cây (thư mục cài không tích tay vẫn được thêm làm thư mục cha) → `Ok`; mục ngoài cây không
/// tính; bỏ chọn một tệp → `Err`; app cài lại bỏ chọn tệp → `Ok`.
#[test]
fn copy_whole_needs_whole_install_tree() {
    let m = tree_manifest();
    assert_eq!(
        tree_error(&m, &[10, 11, 12, 13], AppStrategy::CopyWhole),
        None
    );
    assert_eq!(tree_error(&m, &[11, 12, 13], AppStrategy::CopyWhole), None);
    let why = tree_error(&m, &[10, 12, 13, 14], AppStrategy::CopyWhole).unwrap();
    assert!(why.starts_with("App 5: "), "{why}");
    assert_eq!(
        tree_error(&m, &[10, 11, 12], AppStrategy::CopyWhole),
        Some(why)
    );
    assert_eq!(tree_error(&m, &[10, 12], AppStrategy::Reinstall), None);
    assert_eq!(tree_error(&m, &[10, 12], AppStrategy::Skip), None);
}

/// Tệp nhạy cảm trong cây không tích → `Err` với câu đúng (GUI hiện nguyên văn).
#[test]
fn unticked_sensitive_file_in_tree_is_refused_with_hint() {
    let m = tree_manifest();
    assert_eq!(
        tree_error(&m, &[10, 11, 13], AppStrategy::CopyWhole).as_deref(),
        Some(
            format!("App 5: chưa chọn đủ tệp trong thư mục cài; {INSTALL_TREE_INCOMPLETE}")
                .as_str()
        )
    );
    assert_eq!(
        INSTALL_TREE_INCOMPLETE,
        "tích các mục nhạy cảm trong thư mục cài, hoặc đổi ứng dụng sang cài lại"
    );
    // GUI dò phần này để nêu tên app (apps/gui install_tree.rs): câu giữ nguyên.
    assert_eq!(INSTALL_TREE_REFUSED, "chưa chọn đủ tệp trong thư mục cài");
}

/// Thư mục cài `ΑΣ`, mục bỏ chọn viết `ας\a.dll` (sigma cuối từ): cùng thư mục với NTFS → phải `Err`.
#[test]
fn greek_final_sigma_still_counts_as_inside_tree() {
    assert_eq!(greek_tree_error("ας"), Some(()));
}

/// Như trên với sigma giữa từ `ασ\a.dll`: NTFS coi `σ`, `ς`, `Σ` là một, còn `to_lowercase` thì không,
/// nên `narrowed` so bằng bậc lỏng (`tos_model::name::path_under_loose`) để mục bỏ chọn không lọt.
#[test]
fn greek_medial_sigma_still_counts_as_inside_tree() {
    assert_eq!(greek_tree_error("ασ"), Some(()));
}

/// `Some(())` khi `narrowed` từ chối app có thư mục cài `ΑΣ` mà bỏ chọn `<dir>\a.dll`.
fn greek_tree_error(dir: &str) -> Option<()> {
    let mut m = tree_manifest();
    let path = |rel: &str| LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap();
    m.items.push(item(
        20,
        ItemKind::Directory(DirItem {
            path: path("ΑΣ"),
            attributes: 0x10,
            sddl: None,
        }),
    ));
    m.items.push(item(
        21,
        ItemKind::File(FileItem {
            path: path(&format!(r"{dir}\a.dll")),
            size: 1,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        }),
    ));
    m.apps[0].install_dir = Some(path("ΑΣ"));
    m.apps[0].components = vec![ItemId(20), ItemId(21)];
    m.apps[0].sensitive = vec![];
    tree_error(&m, &[20], AppStrategy::CopyWhole).map(|_| ())
}
