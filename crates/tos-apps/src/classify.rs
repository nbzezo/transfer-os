//! P4-5: phân loại Xanh/Vàng/Đỏ (`tos_model::Tier`) kèm lý do tiếng Việt và chiến lược đề xuất.
//!
//! Hàm thuần [`classify`]: đầu vào là những gì máy nguồn đã biết về app ([`ClassifyInput`]); đầu ra là mức, mã lý do
//! chặn (`AppBlock`), chiến lược đề xuất (`AppStrategy`) và câu lý do cho người đọc. Không đọc máy, không đoán theo tên:
//! mọi lý do chặn đến từ dữ liệu cấu trúc mà bên gọi đã thu (dịch vụ kernel, Security Center, quy tắc, nguồn Appx).
//!
//! **Trước hết**: `blocks` có `System` ⇒ app **không vào manifest** ([`Classification::in_manifest`] = `false`), kể cả
//! khi có lý do Đỏ (ADR 0013 mục 1: bỏ như `excluded.json`). Bên dựng manifest **phải** bỏ app đó trước khi tạo
//! `AppRecord`. Mức và chiến lược dưới đây vẫn được tính, chỉ để giữ chỗ cho tùy chọn "hiện cả app hệ thống" về sau.
//!
//! Xét **theo thứ tự**, dòng đầu tiên khớp quyết định mức (Đỏ thắng mọi thứ):
//!
//! | # | Điều kiện | Mức | Chiến lược |
//! |---|---|---|---|
//! | 1 | `blocks` có `Driver`, `Antivirus` hoặc `MachineLicense` | Đỏ | `ManualOnly` |
//! | 2 | `blocks` có `System` | Vàng | `Skip` |
//! | 3 | mã winget tin cậy (≥ [`WINGET_CONFIDENT`], không `Fuzzy`) | Xanh | `Reinstall` |
//! | 4 | có quy tắc (`rule`) | Xanh | `CopyWhole`, hoặc `ManualOnly` nếu bị cấm chép nguyên khối |
//! | 5 | còn lại (mã winget dưới ngưỡng hay `Fuzzy`, không có mã) | Vàng | như dòng 4 |
//!
//! Chép nguyên khối bị cấm khi `blocks` có `Driver`, `System`, `Packaged`, `InstallDirUnmapped` hoặc
//! `ComponentsUnreadable` (ADR 0013 mục 5, ADR 0014 mục 7). Mức Đỏ luôn
//! đi cùng `Driver`/`Antivirus`/`MachineLicense`, đúng ràng buộc `Manifest::check_apps`.
//!
//! Khác kiến trúc **không** đổi mức hay chiến lược (ADR 0013 mục 1, 5): đó là việc của planner phía đích. Với
//! `Reinstall` winget tự chọn bản đúng kiến trúc; với `CopyWhole` chỉ thêm câu cảnh báo, máy đích kiểm lại (ADR 0014).
//!
//! Chiến lược chỉ là **đề xuất** của máy nguồn: máy đích tự cưỡng chế lại theo `blocks`/`tier` (ADR 0013 mục 5).
//! Không log tên app hay mã winget (ADR 0013 mục 9).

use tos_model::{
    AppBlock, AppSource, AppStrategy, Arch, Tier, WINGET_CONFIDENT, WingetHow, WingetMatch,
};

use crate::scan::ScannedApp;

/// Những gì máy nguồn biết về một app, đủ để phân loại.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassifyInput {
    /// Có quy tắc `rules/apps` khớp (P4-3).
    pub has_rule: bool,
    /// Mã winget đã tìm (P4-2); `None` = không có mã.
    pub winget: Option<WingetMatch>,
    /// Lý do chặn bên gọi đã thu từ dữ liệu cấu trúc (thứ tự, trùng không quan trọng).
    pub blocks: Vec<AppBlock>,
    /// Kiến trúc bản cài trên máy nguồn (P4-1); `None` = không rõ.
    pub arch: Option<Arch>,
    /// Kiến trúc máy đích nếu đã biết (kết nối ghép đôi); `None` = chưa biết, không coi là lệch.
    pub target_arch: Option<Arch>,
}

/// Kết quả phân loại một app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    pub tier: Tier,
    /// Đã sắp và bỏ trùng (đi vào `AppRecord::blocks`).
    pub blocks: Vec<AppBlock>,
    /// Đề xuất cho `AppRecord::strategy`.
    pub strategy: AppStrategy,
    /// Câu tiếng Việt cho `AppRecord::reasons`, theo thứ tự quan trọng.
    pub reasons: Vec<String>,
    /// `false` ⇒ không tạo `AppRecord`: mọi app có `AppBlock::System`, kể cả mức Đỏ.
    pub in_manifest: bool,
}

/// Lý do chặn suy ra được ngay từ kết quả quét (P4-1): gói Appx ⇒ `Packaged`. Các lý do khác (driver, antivirus,
/// bản quyền, thành phần hệ thống) cần nguồn dữ liệu riêng do bên gọi thu, không đoán theo tên.
pub fn scan_blocks(app: &ScannedApp) -> Vec<AppBlock> {
    if app.sources.contains(&AppSource::Appx) {
        vec![AppBlock::Packaged]
    } else {
        Vec::new()
    }
}

/// `blocks` có lý do buộc mức Đỏ (khớp `Manifest::check_apps`).
pub fn forces_red(blocks: &[AppBlock]) -> bool {
    blocks.iter().any(|b| {
        matches!(
            b,
            AppBlock::Driver | AppBlock::Antivirus | AppBlock::MachineLicense
        )
    })
}

/// `blocks` cấm chép nguyên khối (ADR 0013 mục 5; ADR 0014 mục 7 thêm `InstallDirUnmapped`, `ComponentsUnreadable`).
pub fn forbids_copy_whole(blocks: &[AppBlock]) -> bool {
    blocks.iter().any(|b| {
        matches!(
            b,
            AppBlock::Driver
                | AppBlock::System
                | AppBlock::Packaged
                | AppBlock::InstallDirUnmapped
                | AppBlock::ComponentsUnreadable
        )
    })
}

/// Mã winget đủ tin cậy để đề xuất cài lại: ≥ [`WINGET_CONFIDENT`] và không phải tìm mờ.
pub fn winget_confident(m: &WingetMatch) -> bool {
    m.how != WingetHow::Fuzzy && m.confidence <= 100 && m.confidence >= WINGET_CONFIDENT
}

/// Bản cài kiến trúc `app` có chạy tự nhiên trên máy `target` không. x86 chạy mọi nơi (WOW64); x64 trên Arm64 chỉ
/// chạy qua giả lập nên coi là lệch; Arm64 chỉ chạy trên Arm64. Thiếu một bên ⇒ không coi là lệch.
pub fn arch_mismatch(app: Option<Arch>, target: Option<Arch>) -> bool {
    match (app, target) {
        (Some(a), Some(t)) => match a {
            Arch::X86 => false,
            Arch::X64 => t != Arch::X64,
            Arch::Arm64 => t != Arch::Arm64,
        },
        _ => false,
    }
}

/// Phân loại một app theo bảng ở đầu module.
pub fn classify(input: &ClassifyInput) -> Classification {
    let mut c = classify_tier(input);
    c.in_manifest = !c.blocks.contains(&AppBlock::System);
    c
}

fn classify_tier(input: &ClassifyInput) -> Classification {
    let mut blocks = input.blocks.clone();
    blocks.sort();
    blocks.dedup();
    let mut reasons: Vec<String> = blocks
        .iter()
        .map(|b| block_reason(*b).to_string())
        .collect();
    let mismatch = arch_mismatch(input.arch, input.target_arch);
    let no_copy = forbids_copy_whole(&blocks);
    let fallback = if no_copy {
        AppStrategy::ManualOnly
    } else {
        AppStrategy::CopyWhole
    };

    // 1. Đỏ thắng mọi thứ.
    if forces_red(&blocks) {
        reasons.push("Chỉ hướng dẫn cài lại bằng tay trên máy mới.".into());
        return Classification {
            tier: Tier::Red,
            blocks,
            strategy: AppStrategy::ManualOnly,
            reasons,
            in_manifest: true,
        };
    }
    // 2. Thành phần hệ thống: không chuyển.
    if blocks.contains(&AppBlock::System) {
        return Classification {
            tier: Tier::Yellow,
            blocks,
            strategy: AppStrategy::Skip,
            reasons,
            in_manifest: true,
        };
    }
    let confident = input.winget.as_ref().is_some_and(winget_confident);
    // 3. Cài lại bằng winget (winget tự chọn bản đúng kiến trúc của máy mới).
    if confident {
        reasons.push("Có trên winget: cài lại trên máy mới rồi chép cài đặt.".into());
        return Classification {
            tier: Tier::Green,
            blocks,
            strategy: AppStrategy::Reinstall,
            reasons,
            in_manifest: true,
        };
    }
    match &input.winget {
        Some(m) if !confident => reasons.push(if m.how == WingetHow::Fuzzy {
            "Mã winget chỉ là đoán theo tên, cần người kiểm.".into()
        } else {
            "Mã winget chưa đủ tin cậy để tự cài lại.".into()
        }),
        None => reasons.push("Không tìm thấy trên winget.".into()),
        _ => {}
    }
    // 4. Có quy tắc: cài đặt mang sang được, nhưng không cài lại tự động.
    if mismatch && !no_copy {
        reasons.push("Bản cài khác kiến trúc máy mới.".into());
    }
    if input.has_rule {
        reasons.push(copy_reason(no_copy, mismatch).into());
        return Classification {
            tier: Tier::Green,
            blocks,
            strategy: fallback,
            reasons,
            in_manifest: true,
        };
    }
    // 5. Còn lại.
    reasons.push(copy_reason(no_copy, mismatch).into());
    Classification {
        tier: Tier::Yellow,
        blocks,
        strategy: fallback,
        reasons,
        in_manifest: true,
    }
}

fn copy_reason(no_copy: bool, mismatch: bool) -> &'static str {
    if no_copy {
        "Không chép nguyên khối được: cài lại bằng tay."
    } else if mismatch {
        "Đề xuất chép nguyên khối; máy mới sẽ kiểm lại kiến trúc trước khi chép, không được thì cài tay."
    } else {
        "Chỉ chép nguyên khối được."
    }
}

/// Câu tiếng Việt cho từng mã lý do chặn.
pub fn block_reason(b: AppBlock) -> &'static str {
    match b {
        AppBlock::Driver => "Có driver hoặc dịch vụ nhân hệ thống.",
        AppBlock::Antivirus => "Là phần mềm diệt virus hoặc tường lửa.",
        AppBlock::MachineLicense => "Bản quyền gắn với máy cũ.",
        AppBlock::System => "Là thành phần của Windows, không cần chuyển.",
        AppBlock::Packaged => "Là gói Microsoft Store, chỉ cài lại được.",
        AppBlock::InstallDirUnmapped => {
            "Thư mục cài nằm ngoài Program Files và hồ sơ người dùng, không chép nguyên khối được."
        }
        AppBlock::ComponentsUnreadable => {
            "Không đọc được dịch vụ, tác vụ định kỳ, lối tắt hay đăng ký COM của ứng dụng, không chép nguyên khối được."
        }
    }
}
