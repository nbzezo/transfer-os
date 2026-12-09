//! Luồng của mục cài đặt ở hai đầu lõi (ADR 0010 mục 4, 6), phần không phụ thuộc Windows:
//!
//! - [`normalize_user_streams`]: chuẩn hóa manifest trước khi ghi gói — luồng của mục phiên user
//!   chỉ giữ khi user đó đọc được file nguồn trong bản chụp (phép kiểm do `win` cung cấp).
//! - [`copy_exact`]: chép một luồng ra file staging với bộ đệm cố định, đúng số byte đã khai.
//!
//! Nối vào agent ở C-4 (ADR 0011: quét/xuất gói trong agent, định tuyến mục user qua `UserTask`).

use std::io::{Read, Write};

use tos_model::{Item, ItemId, ItemKind, ModelError, RunContext, SettingStream, Sid};

/// Bộ đệm cố định khi chép luồng (không đọc cả file vào RAM).
const COPY_BUF: usize = 64 * 1024;

/// Một luồng bị bỏ khi chuẩn hóa: id mục và tên luồng. Không mang payload hay đường dẫn nguồn
/// (ADR 0008), đủ để ghi log và báo "máy mới làm tay".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedStream {
    pub item: ItemId,
    pub stream: String,
}

/// ADR 0010 mục 4 bước 2: với mỗi luồng của mục `RunContext::User` có `owner == user`, giữ luồng
/// khi `readable` đạt, ngược lại bỏ khỏi `streams` (payload giữ nguyên tên luồng → applier đích
/// trả `Manual`, mục 1). Không đổi gì khác của mục; mục `Admin` và mục của user khác giữ nguyên.
///
/// Không lấy được token của task (bước 1) → gọi với `readable` luôn `false`: mọi luồng của user đó
/// bị bỏ. Tất định: cùng mục và cùng kết quả kiểm → cùng manifest.
pub fn normalize_user_streams(
    items: &mut [Item],
    user: &Sid,
    mut readable: impl FnMut(&SettingStream) -> bool,
) -> Vec<DroppedStream> {
    let mut dropped = Vec::new();
    for item in items
        .iter_mut()
        .filter(|i| i.context == RunContext::User && i.owner.as_ref() == Some(user))
    {
        let id = item.id;
        let ItemKind::Setting(s) = &mut item.kind else {
            continue;
        };
        s.streams.retain(|st| {
            let keep = readable(st);
            if !keep {
                dropped.push(DroppedStream {
                    item: id,
                    stream: st.name.clone(),
                });
            }
            keep
        });
    }
    dropped
}

/// Chép đúng `size` byte từ `src` sang `dst` với bộ đệm cố định. Nguồn dài hơn hoặc ngắn hơn
/// `size` → lỗi (gói hỏng hoặc bị sửa); lỗi không nêu nội dung.
pub fn copy_exact(src: &mut dyn Read, dst: &mut dyn Write, size: u64) -> Result<(), ModelError> {
    let mut buf = vec![0u8; COPY_BUF];
    let mut done = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        done += n as u64;
        if done > size {
            return Err(ModelError::Other(format!(
                "luồng dài hơn {size} byte đã khai"
            )));
        }
        dst.write_all(&buf[..n])?;
    }
    if done != size {
        return Err(ModelError::Other(format!(
            "luồng chỉ có {done} byte, đã khai {size}"
        )));
    }
    dst.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tos_model::{LogicalPath, PathRoot, SettingItem, SettingKind};

    fn sid(n: u32) -> Sid {
        Sid(format!("S-1-5-21-1-2-3-{n}"))
    }

    fn stream(name: &str, size: u64) -> SettingStream {
        SettingStream {
            name: name.into(),
            size,
            source: LogicalPath::new(PathRoot::Drive('D'), format!("Pictures\\{name}.jpg"))
                .unwrap(),
        }
    }

    fn item(id: u64, context: RunContext, owner: Option<Sid>, streams: &[&str]) -> Item {
        Item {
            id: ItemId(id),
            group: String::new(),
            context,
            owner,
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Personalization,
                name: format!("muc-{id}"),
                payload: serde_json::json!({ "wallpaper": { "stream": streams.first() } }),
                streams: streams.iter().map(|n| stream(n, 3)).collect(),
            }),
        }
    }

    fn names(i: &Item) -> Vec<&str> {
        match &i.kind {
            ItemKind::Setting(s) => s.streams.iter().map(|st| st.name.as_str()).collect(),
            _ => vec![],
        }
    }

    /// ADR 0010 mục 4: chỉ luồng của mục phiên user thuộc đúng user được kiểm; luồng không đạt bị
    /// bỏ, payload và các trường khác giữ nguyên; mục Admin, mục user khác không bị kiểm.
    #[test]
    fn only_streams_of_that_users_items_are_checked() {
        let (a, b) = (sid(1001), sid(1002));
        let mut items = vec![
            item(0, RunContext::User, Some(a.clone()), &["ok", "cam"]),
            item(1, RunContext::Admin, None, &["cam"]),
            item(2, RunContext::User, Some(b.clone()), &["cam"]),
            item(3, RunContext::User, Some(a.clone()), &["cam"]),
        ];
        let before = items[0].clone();
        let mut asked = Vec::new();
        let dropped = normalize_user_streams(&mut items, &a, |st| {
            asked.push(st.name.clone());
            st.name != "cam"
        });
        assert_eq!(asked, ["ok", "cam", "cam"]);
        assert_eq!(
            dropped,
            [
                DroppedStream {
                    item: ItemId(0),
                    stream: "cam".into()
                },
                DroppedStream {
                    item: ItemId(3),
                    stream: "cam".into()
                },
            ]
        );
        assert_eq!(names(&items[0]), ["ok"]);
        assert_eq!(names(&items[1]), ["cam"]);
        assert_eq!(names(&items[2]), ["cam"]);
        assert!(names(&items[3]).is_empty());
        let (ItemKind::Setting(now), ItemKind::Setting(was)) = (&items[0].kind, &before.kind)
        else {
            unreachable!()
        };
        assert_eq!(now.payload, was.payload);
        assert_eq!(now.name, was.name);
        // Bước 1 lỗi (không có token): mọi luồng của user bị bỏ.
        let dropped = normalize_user_streams(&mut items, &a, |_| false);
        assert_eq!(dropped.len(), 1);
        assert!(names(&items[0]).is_empty());
        assert_eq!(names(&items[2]), ["cam"]);
    }

    #[test]
    fn copy_exact_checks_the_declared_size() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut out = Vec::new();
        copy_exact(&mut data.as_slice(), &mut out, data.len() as u64).unwrap();
        assert_eq!(out, data);

        let mut out = Vec::new();
        let e = copy_exact(&mut data.as_slice(), &mut out, 1000).unwrap_err();
        assert!(e.to_string().contains("dài hơn"), "{e}");
        assert!(out.len() <= COPY_BUF, "dừng sớm, không chép hết");

        let e = copy_exact(&mut &data[..10], &mut Vec::new(), 11).unwrap_err();
        assert!(e.to_string().contains("10 byte"), "{e}");
    }
}
