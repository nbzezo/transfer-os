//! Items of each app's install folder, for the selection screen (ADR 0014 mục 8 bước 3).
//!
//! An app moved whole (`CopyWhole`) must carry every `File`/`Directory` under its `install_dir`, or the old machine
//! refuses to export (`Manifest::narrowed`) and the new one stops before its services, tasks and shortcuts. The screen
//! locks those items and holds the export until the sensitive ones are ticked by hand. "Under" is decided here with
//! the same loose NTFS comparison as `narrowed` (`tos_model::name::path_under_loose`: in doubt, inside), because
//! TypeScript has no NTFS case table (Kelvin sign, dotted I, final sigma).

use std::collections::BTreeMap;

use serde::Serialize;
use tos_model::{
    AppId, INSTALL_TREE_REFUSED, ItemId, ItemKind, LogicalPath, Manifest, PathRoot,
    name::path_under_loose,
};

/// Items under (or equal to) one app's install folder, in manifest order, with the tree folders `narrowed` keeps.
#[derive(Serialize, Debug, PartialEq)]
pub struct AppTree {
    pub app: AppId,
    pub items: Vec<ItemId>,
    /// `(item, folders)`: every `File`/`Directory` of the manifest, in or out of the tree, that makes `narrowed` keep
    /// `Directory` items of this tree when chosen (its parent folders: same root, every `\`-prefix of its lower-cased
    /// path). A sensitive folder of the tree is thus kept by a chosen child, as the export does. Out of the tree too:
    /// the loose comparison and `to_lowercase` do not agree on every name.
    pub parents: Vec<(ItemId, Vec<ItemId>)>,
}

fn path_of(kind: &ItemKind) -> Option<&LogicalPath> {
    match kind {
        ItemKind::File(f) => Some(&f.path),
        ItemKind::Directory(d) => Some(&d.path),
        _ => None,
    }
}

/// The `(root, lower-cased prefix)` pairs `narrowed` adds for a chosen item at `p`: the root, then each prefix before
/// a `\`. Same code as `Manifest::narrowed` (tos-model narrow.rs), so the screen keeps what the export keeps.
fn parent_keys(p: &LogicalPath) -> Vec<(PathRoot, String)> {
    let rel = p.rel.to_lowercase();
    let mut keys = vec![(p.root.clone(), String::new())];
    for (i, _) in rel.match_indices('\\') {
        keys.push((p.root.clone(), rel[..i].to_string()));
    }
    keys
}

/// One entry per app that has an `install_dir`, whatever its strategy: the screen applies the rule only while the
/// app is chosen as `CopyWhole`. Every `File`/`Directory` of the manifest counts, not only the app's `components`,
/// as in `narrowed`.
pub fn install_trees(m: &Manifest) -> Vec<AppTree> {
    m.apps
        .iter()
        .filter_map(|a| {
            let dir = a.install_dir.as_ref()?;
            let tree: Vec<_> = m
                .items
                .iter()
                .filter(|i| path_of(&i.kind).is_some_and(|p| path_under_loose(p, dir)))
                .collect();
            let mut folders: BTreeMap<(PathRoot, String), Vec<ItemId>> = BTreeMap::new();
            for i in &tree {
                if let ItemKind::Directory(d) = &i.kind {
                    folders
                        .entry((d.path.root.clone(), d.path.rel.to_lowercase()))
                        .or_default()
                        .push(i.id);
                }
            }
            let parents = m
                .items
                .iter()
                .filter_map(|i| {
                    let ups: Vec<ItemId> = parent_keys(path_of(&i.kind)?)
                        .iter()
                        .filter_map(|k| folders.get(k))
                        .flatten()
                        .copied()
                        .filter(|&id| id != i.id)
                        .collect();
                    (!ups.is_empty()).then_some((i.id, ups))
                })
                .collect();
            Some(AppTree {
                app: a.id,
                items: tree.iter().map(|i| i.id).collect(),
                parents,
            })
        })
        .collect()
}

/// What the webview gets: the trees, and the words by which `narrowed` refuses an incomplete one
/// ([`INSTALL_TREE_REFUSED`]), so the screen names the app without a hand copy of them.
#[derive(Serialize, Debug, PartialEq)]
pub struct InstallTrees {
    pub trees: Vec<AppTree>,
    pub refused: &'static str,
}

/// `install_trees` for the webview (`src/ipc`). Pure: no agent call, no state.
#[tauri::command]
pub fn install_trees_of(manifest: Manifest) -> InstallTrees {
    InstallTrees {
        trees: install_trees(&manifest),
        refused: INSTALL_TREE_REFUSED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;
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
                // As `narrowed` lower-cases (`str::to_lowercase` folds the Kelvin sign to `k`): the folder keeps
                // every item below it; `data` (3) keeps its file (5) too.
                parents: vec![
                    (ItemId(2), vec![ItemId(1)]),
                    (ItemId(3), vec![ItemId(1)]),
                    (ItemId(4), vec![ItemId(1)]),
                    (ItemId(5), vec![ItemId(1), ItemId(3)]),
                ],
            }]
        );
    }

    /// Two tree folders that lower-case alike are both kept by a chosen child, as `narrowed` keeps every folder at a
    /// parent prefix; a folder outside the tree is never listed.
    #[test]
    fn parents_are_every_tree_folder_at_a_parent_prefix() {
        let m = manifest(
            vec![
                dir(1, ProgramFiles, "App"),
                dir(2, ProgramFiles, r"App\Cfg"),
                dir(3, ProgramFiles, r"App\CFG"),
                file(4, ProgramFiles, r"app\cfg\a.ini"),
                dir(5, ProgramFiles, "Other"),
            ],
            vec![app(1, Some(at(ProgramFiles, "App")), &[1, 2, 3, 4])],
        );
        let t = &install_trees(&m)[0];
        assert_eq!(t.items, [1, 2, 3, 4].map(ItemId));
        assert_eq!(
            t.parents,
            [
                (ItemId(2), vec![ItemId(1)]),
                (ItemId(3), vec![ItemId(1)]),
                (ItemId(4), [1, 2, 3].map(ItemId).to_vec()),
            ]
        );
    }

    /// The screen's rule, as `incompleteTrees` of src/screens/chon/model.ts applies it to `install_trees_of`: every
    /// app moved whole has each item of its tree ticked, or among the `parents` of a ticked item.
    fn screen_allows(m: &Manifest, whole: &BTreeSet<AppId>, selected: &BTreeSet<ItemId>) -> bool {
        install_trees(m)
            .iter()
            .filter(|t| whole.contains(&t.app))
            .all(|t| {
                let mut kept: BTreeSet<ItemId> = selected.clone();
                for (id, ups) in &t.parents {
                    if selected.contains(id) {
                        kept.extend(ups);
                    }
                }
                t.items.iter().all(|id| kept.contains(id))
            })
    }

    /// Every choice of items and of moved-whole apps (the rest skipped) of `m`: the screen lets the export go
    /// exactly when `Manifest::narrowed` takes it, and a refusal carries [`INSTALL_TREE_REFUSED`].
    fn screen_agrees_with_narrowed(m: &Manifest) {
        let items: Vec<ItemId> = m.items.iter().map(|i| i.id).collect();
        let apps: Vec<AppId> = m.apps.iter().map(|a| a.id).collect();
        for pick in 0u32..1 << items.len() {
            let selected: BTreeSet<ItemId> = (0..items.len())
                .filter(|n| pick & 1 << n != 0)
                .map(|n| items[n])
                .collect();
            for moved in 0u32..1 << apps.len() {
                let whole: BTreeSet<AppId> = (0..apps.len())
                    .filter(|n| moved & 1 << n != 0)
                    .map(|n| apps[n])
                    .collect();
                let plan = Plan {
                    package_id: m.package_id.clone(),
                    selected: selected.iter().copied().collect(),
                    user_map: vec![],
                    apps: apps
                        .iter()
                        .map(|&app| AppChoice {
                            app,
                            strategy: if whole.contains(&app) {
                                AppStrategy::CopyWhole
                            } else {
                                AppStrategy::Skip
                            },
                            launch_check: true,
                        })
                        .collect(),
                    on_conflict: ConflictPolicy::KeepBoth,
                };
                let export = m.narrowed(&plan);
                if let Err(e) = &export {
                    assert!(e.to_string().contains(INSTALL_TREE_REFUSED), "{e}");
                }
                assert_eq!(
                    screen_allows(m, &whole, &selected),
                    export.is_ok(),
                    "selected {selected:?}, whole {whole:?}: {export:?}"
                );
            }
        }
    }

    /// Items of A's install folder owned by B (one sensitive): whatever B is set to, A needs them all.
    #[test]
    fn agrees_with_narrowed_when_another_app_owns_part_of_the_tree() {
        let mut b = app(2, Some(at(ProgramFiles, "B")), &[4, 2, 3]);
        b.sensitive = vec![ItemId(3)];
        screen_agrees_with_narrowed(&manifest(
            vec![
                dir(1, ProgramFiles, "A"),
                file(2, ProgramFiles, r"A\x.exe"),
                file(3, ProgramFiles, r"A\lic.key"),
                file(4, ProgramFiles, r"B\b.exe"),
            ],
            vec![app(1, Some(at(ProgramFiles, "A")), &[1]), b],
        ));
    }

    /// A sensitive folder of the tree (kept by a ticked child, as `narrowed` keeps it), a guessed file.
    #[test]
    fn agrees_with_narrowed_on_a_sensitive_folder_and_a_guessed_item() {
        let mut a = app(1, Some(at(ProgramFiles, "Kit")), &[1, 2, 3, 4]);
        a.sensitive = vec![ItemId(2)];
        a.guessed = vec![ItemId(4)];
        screen_agrees_with_narrowed(&manifest(
            vec![
                dir(1, ProgramFiles, "Kit"),
                dir(2, ProgramFiles, r"Kit\Data"),
                file(3, ProgramFiles, r"Kit\Data\a.db"),
                file(4, ProgramFiles, r"Kit\k.exe"),
                file(5, ProgramData, r"Kit\out.ini"),
            ],
            vec![a],
        ));
    }

    /// Names that differ by case or by the Kelvin sign, two folders that lower-case alike, the install folder not
    /// scanned as an item, another app's folder sharing the prefix.
    #[test]
    fn agrees_with_narrowed_across_case_and_the_kelvin_sign() {
        screen_agrees_with_narrowed(&manifest(
            vec![
                dir(1, ProgramFiles, "\u{212A}IT\\Cfg"),
                dir(2, ProgramFiles, r"kit\CFG"),
                file(3, ProgramFiles, r"KIT\cfg\a.ini"),
                file(4, ProgramFiles, r"Kit\k.exe"),
                file(5, ProgramFiles, r"KitX\x.exe"),
            ],
            vec![
                app(1, Some(at(ProgramFiles, "Kit")), &[1, 2, 3, 4]),
                app(2, Some(at(ProgramFiles, "KitX")), &[5]),
            ],
        ));
    }

    /// A file out of the tree that keeps a sensitive folder of it: `ϑ` (U+03D1) takes in `Θ` loosely, not `ϴ\a.txt`
    /// (U+03F4), yet `ϴ` and `Θ` lower-case alike, so `narrowed` keeps the folder for the file.
    #[test]
    fn agrees_with_narrowed_when_a_file_out_of_the_tree_keeps_a_folder_of_it() {
        let mut a = app(1, Some(at(ProgramFiles, "\u{03D1}")), &[1]);
        a.sensitive = vec![ItemId(1)];
        let m = manifest(
            vec![
                dir(1, ProgramFiles, "\u{0398}"),
                file(2, ProgramFiles, "\u{03F4}\\a.txt"),
            ],
            vec![a],
        );
        assert_eq!(install_trees(&m)[0].items, [ItemId(1)], "the case itself");
        assert_eq!(install_trees(&m)[0].parents, [(ItemId(2), vec![ItemId(1)])]);
        screen_agrees_with_narrowed(&m);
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

    /// What the webview reads: `[{ app, items, parents: [[item, [folders]]] }]` with plain numbers.
    #[test]
    fn serialized_as_app_and_item_numbers() {
        let t = AppTree {
            app: AppId(7),
            items: vec![ItemId(1), ItemId(3)],
            parents: vec![(ItemId(3), vec![ItemId(1)])],
        };
        assert_eq!(
            serde_json::to_value(vec![t]).unwrap(),
            json!([{ "app": 7, "items": [1, 3], "parents": [[3, [1]]] }])
        );
    }
}
