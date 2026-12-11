//! Đường áp của mục `RunContext::User` khi chạy bằng quyền admin (agent dịch vụ, `tos-cli`): một hàm quyết định
//! chung cho cả hai (R-P2-11, P4-3).

use tos_model::{ApplyContext, Item, ItemKind, PathRoot, RegHive, RunContext, Sid, UserMapping};

/// Mục `RunContext::User` mà tiến trình admin áp đúng cho user đích: chỉ những loại ghi vào hồ sơ hoặc hive của SID
/// đích, không ghi HKCU của tiến trình đang chạy. Mục không phải của user → `false` (không thuộc câu hỏi này).
///
/// - File, thư mục gốc `Profile(_)`: `FileApplier` ghi vào hồ sơ của user đích và đổi SID trong ACL.
/// - Cài đặt (`Setting`): applier ghi HKCU của phiên đang chạy → không (agent đưa sang phiên GUI của user đích,
///   `tos-cli` thành việc làm tay).
/// - Khóa registry của app (`RegistryKey`): `tos_win::regkey::RegistryApplier` ghi vào hive của SID đích
///   (`HKEY_USERS\<SID>` hoặc `NTUSER.DAT`). Chỉ khi hive là `User(src)`, chủ mục là chính `src`, và ánh xạ của
///   `src` đã qua kiểm `CheckCode::TargetAccount`: planner chỉ thêm gốc `Profile(src)` vào `ctx.roots` khi tìm đúng
///   một tài khoản đích và hồ sơ của tài khoản đó đã có (agent và `tos-cli` lập kế hoạch lại sau khi tạo hồ sơ).
///   `sid_map` không dùng được cho việc này: planner bỏ qua ánh xạ khi SID đích trùng SID nguồn.
pub fn admin_applies_user_item(item: &Item, ctx: &ApplyContext) -> bool {
    if item.context != RunContext::User {
        return false;
    }
    match &item.kind {
        ItemKind::File(f) => matches!(f.path.root, PathRoot::Profile(_)),
        ItemKind::Directory(d) => matches!(d.path.root, PathRoot::Profile(_)),
        ItemKind::Setting(_) => false,
        ItemKind::RegistryKey(r) => match &r.hive {
            RegHive::User(src) => {
                item.owner.as_ref() == Some(src)
                    && ctx.roots.contains_key(&PathRoot::Profile(src.clone()))
            }
            // Khóa HKLM mà ghi là của user: gói lệch, không đoán.
            RegHive::LocalMachine => false,
        },
    }
}

/// SID đích mà applier registry ghi vào cho mục khóa registry của user `item` (đã qua [`admin_applies_user_item`]).
pub fn registry_target_user(item: &Item, ctx: &ApplyContext) -> Option<Sid> {
    match &item.kind {
        ItemKind::RegistryKey(r) if admin_applies_user_item(item, ctx) => match &r.hive {
            RegHive::User(src) => Some(ctx.sid_map.get(src).unwrap_or(src).clone()),
            RegHive::LocalMachine => None,
        },
        _ => None,
    }
}

/// Câu cảnh báo khi user đích đang đăng nhập lúc áp khóa registry của user (lead chính, P4-3).
pub fn signed_in_warning(account: &str) -> String {
    format!(
        "Tài khoản {account} đang đăng nhập trên máy mới: khóa registry của ứng dụng vẫn được ghi, nhưng ứng dụng \
         đang chạy có thể ghi đè khi thoát. Sau khi chép xong, đóng các ứng dụng đó hoặc đăng xuất rồi đăng nhập lại."
    )
}

/// Một câu [`signed_in_warning`] cho mỗi user đích đang đăng nhập (`signed_in`) có khóa registry của user sắp áp bằng
/// quyền admin; không dừng tiến trình nào. Tên tài khoản lấy từ `user_map`, không có thì dùng SID đích.
pub fn signed_in_warnings(
    items: &[Item],
    ctx: &ApplyContext,
    user_map: &[UserMapping],
    signed_in: impl Fn(&Sid) -> bool,
) -> Vec<String> {
    let mut seen: Vec<Sid> = Vec::new();
    let mut out = Vec::new();
    for item in items {
        let Some(target) = registry_target_user(item, ctx) else {
            continue;
        };
        if seen.contains(&target) {
            continue;
        }
        seen.push(target.clone());
        if !signed_in(&target) {
            continue;
        }
        let account = item
            .owner
            .as_ref()
            .and_then(|o| user_map.iter().find(|m| &m.source == o))
            .map_or(target.0.as_str(), |m| m.target_account.as_str());
        out.push(signed_in_warning(account));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tos_model::{
        DirItem, ItemId, LogicalPath, RegView, RegistryItem, SettingItem, SettingKind,
    };

    const SRC: &str = "S-1-5-21-1-2-3-1001";
    const DST: &str = "S-1-5-21-4-5-6-1001";

    fn sid(s: &str) -> Sid {
        Sid(s.into())
    }

    fn reg(hive: RegHive, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(1),
            group: "Ứng dụng".into(),
            context: RunContext::User,
            owner: owner.map(sid),
            kind: ItemKind::RegistryKey(RegistryItem {
                hive,
                key: r"Software\Acme".into(),
                view: RegView::Native,
                values: vec![],
                sddl: None,
            }),
        }
    }

    fn mapped(same_sid: bool) -> ApplyContext {
        let mut ctx = ApplyContext::default();
        ctx.roots
            .insert(PathRoot::Profile(sid(SRC)), r"C:\Users\an".into());
        if !same_sid {
            ctx.sid_map.insert(sid(SRC), sid(DST));
        }
        ctx
    }

    #[test]
    fn user_registry_key_needs_checked_mapping() {
        let item = reg(RegHive::User(sid(SRC)), Some(SRC));
        // Ánh xạ qua kiểm (SID khác, hoặc trùng SID như tài khoản domain: `sid_map` trống).
        assert!(admin_applies_user_item(&item, &mapped(false)));
        assert_eq!(registry_target_user(&item, &mapped(false)), Some(sid(DST)));
        assert!(admin_applies_user_item(&item, &mapped(true)));
        assert_eq!(registry_target_user(&item, &mapped(true)), Some(sid(SRC)));
        // Chưa ánh xạ (hoặc hồ sơ chưa có): việc làm tay, kể cả khi `sid_map` có SID.
        let mut only_map = ApplyContext::default();
        only_map.sid_map.insert(sid(SRC), sid(DST));
        assert!(!admin_applies_user_item(&item, &only_map));
        assert!(!admin_applies_user_item(&item, &ApplyContext::default()));
        assert_eq!(registry_target_user(&item, &only_map), None);
        // Chủ mục khác hive, không có chủ, hay HKLM ghi là của user: làm tay.
        let other = "S-1-5-21-1-2-3-1002";
        assert!(!admin_applies_user_item(
            &reg(RegHive::User(sid(SRC)), Some(other)),
            &mapped(false)
        ));
        assert!(!admin_applies_user_item(
            &reg(RegHive::User(sid(SRC)), None),
            &mapped(false)
        ));
        assert!(!admin_applies_user_item(
            &reg(RegHive::LocalMachine, Some(SRC)),
            &mapped(false)
        ));
        // Mục của máy không thuộc câu hỏi này.
        let mut machine = reg(RegHive::LocalMachine, None);
        machine.context = RunContext::Admin;
        assert!(!admin_applies_user_item(&machine, &mapped(false)));
    }

    #[test]
    fn settings_stay_out_and_profile_dirs_stay_in() {
        let ctx = mapped(false);
        let mut s = reg(RegHive::User(sid(SRC)), Some(SRC));
        s.kind = ItemKind::Setting(SettingItem {
            kind: SettingKind::EnvVar,
            name: "PATH".into(),
            payload: serde_json::Value::Null,
            streams: vec![],
        });
        assert!(!admin_applies_user_item(&s, &ctx));
        let dir = |root| {
            ItemKind::Directory(DirItem {
                path: LogicalPath::new(root, "Documents").unwrap(),
                attributes: 0x10,
                sddl: None,
            })
        };
        s.kind = dir(PathRoot::Profile(sid(SRC)));
        assert!(admin_applies_user_item(&s, &ctx));
        s.kind = dir(PathRoot::Drive('D'));
        assert!(!admin_applies_user_item(&s, &ctx));
    }

    #[test]
    fn one_warning_per_signed_in_target() {
        let ctx = mapped(false);
        let mut a = reg(RegHive::User(sid(SRC)), Some(SRC));
        let b = a.clone();
        a.id = ItemId(2);
        let unmapped = reg(
            RegHive::User(sid("S-1-5-21-9-9-9-1001")),
            Some("S-1-5-21-9-9-9-1001"),
        );
        let map = [UserMapping {
            source: sid(SRC),
            target_account: r"MAYMOI\an".into(),
        }];
        let items = [a, b, unmapped];
        let w = signed_in_warnings(&items, &ctx, &map, |s| s == &sid(DST));
        assert_eq!(w, [signed_in_warning(r"MAYMOI\an")]);
        assert!(signed_in_warnings(&items, &ctx, &map, |_| false).is_empty());
        // Không có trong `user_map`: dùng SID đích.
        assert_eq!(
            signed_in_warnings(&items, &ctx, &[], |_| true),
            [signed_in_warning(DST)]
        );
    }
}
