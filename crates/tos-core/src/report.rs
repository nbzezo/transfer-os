//! Báo cáo sau khi chuyển (P1-10): `report.json` (máy đọc) + `report.html` tĩnh tiếng Việt.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use tos_model::{ItemKind, ItemStatus, Manifest, ModelError, Report};

use crate::journal::io_at;

/// Ghi `report.json` và `report.html` vào `dir` (`reports\<gói>`). Chỉ tạo một cấp: `reports` có sẵn nhờ
/// `FsOps::open_data_root` của bên gọi (CP-7).
pub fn write_report(dir: &Path, report: &Report, manifest: &Manifest) -> Result<(), ModelError> {
    crate::create_one(dir)?;
    let json =
        serde_json::to_string_pretty(report).map_err(|e| ModelError::Other(e.to_string()))?;
    let (j, h) = (dir.join("report.json"), dir.join("report.html"));
    fs::write(&j, json).map_err(io_at(&j))?;
    fs::write(&h, render_html(report, manifest)).map_err(io_at(&h))
}

pub fn status_label(s: ItemStatus) -> &'static str {
    match s {
        ItemStatus::Done => "Xong",
        ItemStatus::Skipped => "Bỏ qua",
        ItemStatus::Failed => "Lỗi",
        ItemStatus::Manual => "Làm tay",
    }
}

pub fn render_html(report: &Report, manifest: &Manifest) -> String {
    let items: BTreeMap<_, _> = manifest.items.iter().map(|i| (i.id, i)).collect();
    let count = |s| report.results.iter().filter(|r| r.status == s).count();
    let mut h = String::new();
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"vi\"><head><meta charset=\"utf-8\">\
<title>Báo cáo chuyển máy</title><style>\
body{{font-family:'Segoe UI Variable','Segoe UI',sans-serif;margin:2rem;color:#1d1d1f}}\
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:.4rem;text-align:left}}\
.failed{{color:#b00020}}.manual{{color:#8a5a00}}</style></head><body>\
<h1>Báo cáo chuyển máy</h1><p>Máy cũ: {} ({} {}) · Gói: {} · Thời gian: {} giây</p>",
        esc(&manifest.source.hostname),
        esc(&manifest.source.os_product),
        esc(&manifest.source.os_display_version),
        esc(&report.package_id),
        report
            .finished_unix
            .saturating_sub(report.started_unix)
            .max(0),
    );
    let _ = write!(
        h,
        "<p>Xong: {} · Bỏ qua: {} · Lỗi: {} · Làm tay: {}</p>",
        count(ItemStatus::Done),
        count(ItemStatus::Skipped),
        count(ItemStatus::Failed),
        count(ItemStatus::Manual),
    );
    if !report.manual_tasks.is_empty() {
        h.push_str("<h2>Việc cần làm tay</h2><ul>");
        for t in &report.manual_tasks {
            let _ = write!(h, "<li><b>{}</b>: {}</li>", esc(&t.title), esc(&t.detail));
        }
        h.push_str("</ul>");
    }
    h.push_str("<h2>Chi tiết</h2><table><tr><th>Nhóm</th><th>Mục</th><th>Kết quả</th><th>Ghi chú</th></tr>");
    for r in &report.results {
        let (group, what) = items.get(&r.id).map_or_else(
            || (String::new(), format!("mục số {}", r.id.0)),
            |i| (i.group.clone(), describe(&i.kind)),
        );
        let class = match r.status {
            ItemStatus::Failed => " class=\"failed\"",
            ItemStatus::Manual => " class=\"manual\"",
            _ => "",
        };
        let _ = write!(
            h,
            "<tr{class}><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&group),
            esc(&what),
            status_label(r.status),
            esc(r.message.as_deref().unwrap_or("")),
        );
    }
    h.push_str("</table></body></html>\n");
    h
}

fn describe(kind: &ItemKind) -> String {
    match kind {
        ItemKind::File(f) => f.path.rel.clone(),
        ItemKind::Directory(d) => format!("{}\\", d.path.rel),
        ItemKind::RegistryKey(r) => r.key.clone(),
        ItemKind::Setting(s) => s.name.clone(),
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use tos_model::{
        Arch, Item, ItemId, ItemResult, MachineInfo, ManualTask, RunContext, SCHEMA_VERSION,
        SettingItem, SettingKind,
    };

    use super::*;

    #[test]
    fn writes_json_and_escaped_html() {
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: "p1".into(),
            created_unix: 0,
            source: MachineInfo {
                hostname: "MAY<CU>".into(),
                os_product: "Windows 10 Pro".into(),
                os_build: 19045,
                os_display_version: "22H2".into(),
                arch: Arch::X64,
                locale: "vi-VN".into(),
            },
            users: vec![],
            items: vec![Item {
                id: ItemId(7),
                group: "Wi-Fi".into(),
                context: RunContext::Admin,
                owner: None,
                kind: ItemKind::Setting(SettingItem {
                    kind: SettingKind::WifiProfile,
                    name: "Nhà & cơ quan".into(),
                    payload: serde_json::Value::Null,
                    streams: vec![],
                }),
            }],
            apps: vec![],
        };
        let report = Report {
            package_id: "p1".into(),
            started_unix: 100,
            finished_unix: 160,
            results: vec![
                ItemResult {
                    id: ItemId(7),
                    status: ItemStatus::Failed,
                    message: Some("lỗi <x>".into()),
                },
                ItemResult {
                    id: ItemId(8),
                    status: ItemStatus::Done,
                    message: None,
                },
            ],
            manual_tasks: vec![ManualTask {
                title: "Đăng nhập Zalo".into(),
                detail: "quét mã QR".into(),
                app: None,
            }],
            apps: vec![],
        };
        let dir = tempfile::tempdir().unwrap();
        write_report(dir.path(), &report, &manifest).unwrap();
        let back: Report =
            serde_json::from_slice(&fs::read(dir.path().join("report.json")).unwrap()).unwrap();
        assert_eq!(back, report);
        let html = fs::read_to_string(dir.path().join("report.html")).unwrap();
        for s in [
            "MAY&lt;CU&gt;",
            "60 giây",
            "Xong: 1 · Bỏ qua: 0 · Lỗi: 1 · Làm tay: 0",
            "Nhà &amp; cơ quan",
            "lỗi &lt;x&gt;",
            "<tr class=\"failed\">",
            "mục số 8",
            "<b>Đăng nhập Zalo</b>",
        ] {
            assert!(html.contains(s), "thiếu {s}");
        }
        assert!(!html.contains("<x>"));
    }
}
