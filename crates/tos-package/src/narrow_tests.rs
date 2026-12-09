//! ADR 0011 mục 1: gói của manifest đã thu hẹp (`Manifest::narrowed`) chỉ chứa dữ liệu mục đã chọn.
//! Module con của `rw_tests` để dùng lại `Mem`, `package`, `write`, `bytes`.

use std::io::Read;

use tos_model::*;

use super::{Mem, bytes, package, write};
use crate::*;

#[test]
fn narrowed_package_holds_only_selected_data() {
    let (m, data) = package((0..4).map(|i| (bytes(300, i), vec![])).collect());
    let plan = Plan {
        package_id: m.package_id.clone(),
        selected: vec![ItemId(3), ItemId(1)],
        user_map: vec![],
        apps: vec![],
        on_conflict: ConflictPolicy::KeepBoth,
    };
    let narrow = m.narrowed(&plan).unwrap();
    // Thư mục 0 là cha của mọi file: tự giữ lại.
    let ids: Vec<u64> = narrow.items.iter().map(|i| i.id.0).collect();
    assert_eq!(ids, [0, 1, 3]);

    let mut mem = Mem::default();
    let index = write(&narrow, &data, &mut mem, 256).unwrap();
    let items: std::collections::BTreeSet<u64> = index.segments.iter().map(|s| s.item.0).collect();
    assert_eq!(items, [1, 3].into(), "chỉ dữ liệu mục đã chọn");
    let raw: u64 = index.chunks.iter().map(|c| c.raw_size).sum();
    assert_eq!(raw, narrow.data_bytes());

    let (back, mut reader) = PackageReader::open(mem).unwrap();
    assert_eq!(back, narrow);
    assert!(
        reader.item_data(ItemId(2)).is_none(),
        "mục không chọn không có trong gói"
    );
    for id in [1, 3] {
        let mut got = vec![];
        reader
            .item_data(ItemId(id))
            .unwrap()
            .stream(None)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == data[&(ItemId(id), None)], "mục {id}");
    }
}
