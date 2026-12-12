//! Items of each app's install folder, for the selection screen (ADR 0014 mục 8 bước 3).
//!
//! An app moved whole (`CopyWhole`) must carry every `File`/`Directory` under its `install_dir`, or the old machine
//! refuses to export (`Manifest::narrowed`) and the new one stops before its services, tasks and shortcuts. The screen
//! locks those items and holds the export until the sensitive ones are ticked by hand. "Under" is decided here with
//! the same loose NTFS comparison as `narrowed` (`tos_model::name::path_under_loose`: in doubt, inside), because
//! TypeScript has no NTFS case table (Kelvin sign, dotted I, final sigma).

use serde::Serialize;
use tos_model::{AppId, ItemId, ItemKind, Manifest, name::path_under_loose};

/// Items under (or equal to) one app's install folder, in manifest order.
#[derive(Serialize, Debug, PartialEq)]
pub struct AppTree {
    pub app: AppId,
    pub items: Vec<ItemId>,
}

/// One entry per app that has an `install_dir`, whatever its strategy: the screen applies the rule only while the
/// app is chosen as `CopyWhole`. Every `File`/`Directory` of the manifest counts, not only the app's `components`,
/// as in `narrowed`.
pub fn install_trees(m: &Manifest) -> Vec<AppTree> {
    m.apps
        .iter()
        .filter_map(|a| {
            let dir = a.install_dir.as_ref()?;
            let items = m
                .items
                .iter()
                .filter(|i| match &i.kind {
                    ItemKind::File(f) => path_under_loose(&f.path, dir),
                    ItemKind::Directory(d) => path_under_loose(&d.path, dir),
                    _ => false,
                })
                .map(|i| i.id)
                .collect();
            Some(AppTree { app: a.id, items })
        })
        .collect()
}

/// `install_trees` for the webview (`src/ipc`). Pure: no agent call, no state.
#[tauri::command]
pub fn install_trees_of(manifest: Manifest) -> Vec<AppTree> {
    install_trees(&manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tos_model::*;

    fn at(root: PathRoot, rel: &str) -> LogicalPath {
        LogicalPath::new(root, rel).unwrap()
    }

    fn item(id: u64, kind: ItemKind) -> Item {
        Item {
            id: ItemId(id),
            group: "App".into(),
            context: RunContext::Admin,
            owner: None,
            kind,
        }
    }

    fn dir(id: u64, root: PathRoot, rel: &str) -> Item {
        item(
            id,
            ItemKind::Directory(DirItem {
                path: at(root, rel),
                attributes: 0,
                sddl: None,
            }),
        )
    }

    fn file(id: u64, root: PathRoot, rel: &str) -> Item {
        item(
            id,
            ItemKind::File(FileItem {
                path: at(root, rel),
                size: 1,
                attributes: 0,
                created_ft: 0,
                modified_ft: 0,
                sddl: None,
                alt_streams: vec![],
                blake3: None,
            }),
        )
    }

    fn app(id: u64, install_dir: Option<LogicalPath>, components: &[u64]) -> AppRecord {
        AppRecord {
            id: AppId(id),
            name: format!("App {id}"),
            version: None,
            publisher: None,
            install_dir,
            sources: vec![AppSource::UninstallKey],
            winget_id: None,
            tier: Tier::Yellow,
            reasons: vec![],
            strategy: AppStrategy::CopyWhole,
            components: components.iter().map(|&c| ItemId(c)).collect(),
            scope: Some(InstallScope::Machine),
            arch: Some(Arch::X64),
            winget_match: None,
            rule: None,
            guessed: vec![],
            sensitive: vec![],
            blocks: vec![],
            notes: vec![],
            runtimes: vec![],
            main_exe: None,
            install_tree: InstallTree::default(),
        }
    }

    fn manifest(items: Vec<Item>, apps: Vec<AppRecord>) -> Manifest {
        Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: "7c1e0a52d9f04b1c".into(),
            created_unix: 1_765_000_000,
            source: MachineInfo {
                hostname: "MAY-CU".into(),
                os_product: "Windows 11 Pro".into(),
                os_build: 26100,
                os_display_version: "24H2".into(),
                arch: Arch::X64,
                locale: "vi-VN".into(),
            },
            users: vec![],
            items,
            apps,
        }
    }

    use PathRoot::{ProgramData, ProgramFiles};

    /// The folder itself, files and folders below it in any case, a name that differs only by the Kelvin sign
    /// (NTFS folds it to `K` loosely), and items of the folder that the app does not own: all inside. A sibling
    /// sharing the prefix, another root and a setting: outside.
    #[test]
    fn the_tree_is_every_file_and_folder_under_the_install_dir_loosely() {
        let m = manifest(
            vec![
                dir(1, ProgramFiles, r"Vendor\Kit"),
                file(2, ProgramFiles, r"VENDOR\kit\app.exe"),
                dir(3, ProgramFiles, r"vendor\Kit\data"),
                file(4, ProgramFiles, "Vendor\\\u{212A}it\\keys.pem"),
                file(5, ProgramFiles, r"Vendor\Kit\data\left.bin"),
                file(6, ProgramFiles, r"Vendor\KitX\other.exe"),
                file(7, ProgramData, r"Vendor\Kit\cfg.ini"),
                dir(8, ProgramFiles, r"Vendor"),
                item(
                    9,
                    ItemKind::Setting(SettingItem {
                        kind: SettingKind::Service,
                        name: "KitSvc".into(),
                        payload: json!({}),
                        streams: vec![],
                    }),
                ),
            ],
            vec![app(
                1,
                Some(at(ProgramFiles, r"Vendor\Kit")),
                &[1, 2, 3, 4, 9],
            )],
        );
        assert_eq!(
            install_trees(&m),
            [AppTree {
                app: AppId(1),
                items: [1, 2, 3, 4, 5].map(ItemId).to_vec(),
            }]
        );
    }

    /// One entry per app with an install folder, whatever the strategy; none for an app without one.
    #[test]
    fn every_app_with_an_install_dir_has_an_entry() {
        let mut reinstall = app(2, Some(at(ProgramFiles, "Two")), &[]);
        reinstall.strategy = AppStrategy::Reinstall;
        let m = manifest(
            vec![
                file(1, ProgramFiles, r"One\a.exe"),
                file(2, ProgramFiles, r"Two\b.exe"),
            ],
            vec![
                app(1, Some(at(ProgramFiles, "One")), &[1]),
                reinstall,
                app(3, None, &[]),
                app(4, Some(at(ProgramFiles, "Empty")), &[]),
            ],
        );
        let got: Vec<_> = install_trees(&m)
            .into_iter()
            .map(|t| (t.app.0, t.items.iter().map(|i| i.0).collect::<Vec<_>>()))
            .collect();
        assert_eq!(got, [(1, vec![1]), (2, vec![2]), (4, vec![])]);
    }

    /// What the webview reads: `[{ app, items }]` with plain numbers.
    #[test]
    fn serialized_as_app_and_item_numbers() {
        let t = AppTree {
            app: AppId(7),
            items: vec![ItemId(1), ItemId(3)],
        };
        assert_eq!(
            serde_json::to_value(vec![t]).unwrap(),
            json!([{ "app": 7, "items": [1, 3] }])
        );
    }
}
