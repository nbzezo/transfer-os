# ADR 0013 — Ứng dụng tầng A: bản ghi app, cài winget, kết quả từng app, lý do chặn

Trạng thái: đã duyệt · 2026-12-10 · lead chính (mục 7 chờ người dùng, tạm (b)); bổ sung 10 ý của phiên điều phối sau duyệt; `SCHEMA_VERSION` 3 · Lead-P4 · làn M (+ cài đặt ở làn A, C, U, W) · mã: `crates/tos-model/src/{manifest,plan,apply,narrow}.rs`,
`crates/tos-ipc/src/lib.rs`, `crates/tos-package/src/lib.rs` (một lời gọi kiểm), `docs/schema/`

## Bối cảnh

Phase 4 cài lại app bằng winget rồi chép cài đặt của app (tầng A). Hợp đồng hiện có:

- `AppRecord { id, name, version, publisher, install_dir, sources, winget_id, tier, reasons, strategy, components }`.
- `JournalAction::AppInstalled { winget_id }` (chưa ai ghi, hoàn tác = gỡ).
- `Report { results: Vec<ItemResult>, manual_tasks }`: chỉ có kết quả từng **mục**, không có kết quả từng **app**.
- `tos-ipc`: `Phase::Installing` có sẵn, không có sự kiện trạng thái từng app.
- `CheckCode::{Arch, License, Wholesale, Antivirus}`: planner đã cảnh báo theo `strategy`/`tier`.
- Chưa có collector/applier nào cho `ItemKind::RegistryKey` (khóa registry của app trong `rules/apps`).

Thiếu, theo task:

| Task | Cần |
|---|---|
| P4-1 | App cài cho cả máy hay cho một user (quyết định cách cài trên máy đích), kiến trúc bản cài |
| P4-2 | Mã winget kèm nguồn và độ tin cậy (GUI hiện "đoán", planner không đề xuất cài lại khi tin cậy thấp) |
| P4-3, P4-4 | Quy tắc nào đã khớp; mục nào là **đoán** hay **nhạy cảm** để mặc định không tích; ghi chú bản quyền |
| P4-5, P5-5 | Lý do chặn dạng mã máy đọc được, và planner **cưỡng chế** chúng khi nhận Plan |
| P4-6 | Cài trên máy đích: ai chạy winget, journal không gỡ nhầm app của người dùng, kết quả và sự kiện từng app, kiểm tra trước |
| P4-10 | GUI cần các trường trên để vẽ sheet từng app |
| P4-12 | Tiến độ bước VSS, cảnh báo OneDrive chờ tải lên, journal `ShadowID` (ADR 0002 "Việc sau") |

Thứ tự gộp hợp đồng giữa ba lead: ADR 0013 → 0014 (tầng B, Lead-P5) → 0016 (tăng dần, Lead-P6). ADR 0014 thêm biến thể
vào các enum dưới đây (`AppBlock::InstallDirUnmapped`, `AppOutcome::{Copied, CopiedPartly}`, `AppState::Checking`,
`AppResult::launch`, `CheckCode::CopyBlocked`), theo đúng khuôn này.

## Quyết định

### 1. `AppRecord` thêm trường (manifest)

```rust
pub struct AppRecord {
    // ... các trường hiện có giữ nguyên ...
    /// Cài cho cả máy hay cho một user. `None` = không biết (gói tạo trước ADR này): app `Reinstall`
    /// khi đó thành việc làm tay, không tự đoán scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<InstallScope>,
    /// Kiến trúc của bản cài trên máy nguồn (P4-1: theo nhánh khóa Uninstall — WOW6432Node là x86 —
    /// hoặc tên gói Appx). Tầng B (ADR 0014) được tinh chỉnh theo PE của exe chính. `None` = không rõ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Cách tìm ra `winget_id`. `None` với `winget_id` có = không biết (gói cũ): coi như độ tin cậy thấp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_match: Option<WingetMatch>,
    /// `AppRule::name` của quy tắc đã khớp (`rules/apps`); `None` = không có quy tắc.
    /// Máy đích tra lại quy tắc **trong bộ quy tắc của chính nó** theo tên này (mục 4.7), không tin gói.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Tập con của `components` do heuristic đoán (P4-4): máy nguồn mặc định không tích, GUI ghi "đoán".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guessed: Vec<ItemId>,
    /// Tập con của `components` lấy từ quy tắc `sensitive: true` (khóa SSH, token): mặc định không tích, GUI cảnh báo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive: Vec<ItemId>,
    /// Lý do không chuyển tự động được, dạng mã. `reasons` vẫn là câu tiếng Việt cho người đọc.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<AppBlock>,
    /// Ghi chú của quy tắc cho người dùng (tiếng Việt): bản quyền, đăng nhập lại, đồng bộ trình duyệt, việc sau khi chuyển.
    /// Máy đích chép thành `ManualTask { app: Some(id) }` khi app được chuyển.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Tag kề (`type` + `user`): `{"type":"machine"}`, `{"type":"user","user":"S-1-5-21-…"}`.
#[serde(tag = "type", content = "user", rename_all = "snake_case")]
pub enum InstallScope {
    Machine,
    /// Cài trong hồ sơ của user nguồn này (khóa Uninstall trong HKCU của họ, Appx của họ).
    User(Sid),
}

pub struct WingetMatch {
    pub how: WingetHow,
    /// 0–100. Planner chỉ đề xuất `Reinstall` khi ≥ `WINGET_CONFIDENT`.
    pub confidence: u8,
}

#[serde(rename_all = "snake_case")]
pub enum WingetHow {
    /// `winget export` trên máy nguồn khớp app đã cài với catalog nguồn `winget` (không chứng minh app được
    /// cài bằng winget, chỉ chứng minh catalog nhận ra nó). Chỉ lấy gói của nguồn tên `winget`.
    Catalog,
    /// `winget_id` trong quy tắc `rules/apps`.
    Rule,
    /// Bảng `rules/winget-map.json` theo tên chuẩn hóa.
    Map,
    /// Tìm mờ theo tên/hãng; luôn < `WINGET_CONFIDENT`.
    Fuzzy,
}

/// Lý do chặn phía nguồn, máy đọc được. Thêm biến thể là đổi hợp đồng (qua ADR).
#[serde(rename_all = "snake_case")]
pub enum AppBlock {
    /// Có driver hoặc service kernel/file system (khóa `Services\*\Type` 1, 2).
    Driver,
    /// Antivirus/tường lửa của hãng thứ ba (đăng ký với Security Center hoặc theo danh sách).
    Antivirus,
    /// Bản quyền gắn phần cứng/máy (theo quy tắc hoặc danh sách).
    MachineLicense,
    /// Thành phần hệ thống (`SystemComponent = 1`, cập nhật Windows, runtime đi kèm máy).
    System,
    /// Gói Store/MSIX: không chép nguyên khối được, chỉ cài lại.
    Packaged,
}

pub const WINGET_CONFIDENT: u8 = 80;
```

Bỏ khỏi bản đề xuất đầu: `stop_processes` trong gói (mục 4.7 lấy từ quy tắc của máy đích).

**Kiểm** — hàm mới `tos_model::Manifest::check_apps(&self) -> Result<(), ModelError>`, được `tos_package::validate`
gọi (một dòng, cửa kiểm gói hiện có ở cả hai đầu):

- `AppRecord::id` không trùng; `guessed ⊆ components`, `sensitive ⊆ components`; `winget_match.is_some()` ⇒ `winget_id.is_some()`; `confidence ≤ 100`;
  `how = Fuzzy` ⇒ `confidence < WINGET_CONFIDENT`.
- `scope = Some(User(sid))` ⇒ `sid` có trong `Manifest::users`.
- `notes` ≤ 8 câu, mỗi câu ≤ 500 ký tự; `rule` ≤ 128 ký tự.
- `blocks` có `Driver`, `Antivirus` hoặc `MachineLicense` ⇒ `tier = Red` (khớp quy ước phân loại dưới; máy đích tự kiểm,
  không tin máy nguồn đã phân loại đúng).

Gói cũ (thiếu mọi trường mới) qua kiểm: mọi ràng buộc trên đều đúng với giá trị mặc định.

**`Manifest::narrowed`** (ADR 0011) lọc `guessed` và `sensitive` cùng `components` (giữ phần giao với `keep`).

**Quy ước phân loại** (P4-5 cài, có test): có `Driver`, `Antivirus` hoặc `MachineLicense` ⇒ `Tier::Red`, đề xuất
`ManualOnly`. `System` ⇒ app không vào manifest (bị bỏ như `excluded.json`); biến thể giữ chỗ cho tùy chọn "hiện cả app hệ
thống" về sau. `Packaged` chặn `CopyWhole`, không chặn `Reinstall`. "Khác kiến trúc" và "máy đích đã có app khác phiên
bản" là phía đích: planner kiểm (mục 5, và ADR 0014 `CheckCode::CopyBlocked`), không phải `AppBlock`.

### 2. Kết quả từng app trong `Report`

```rust
pub struct Report {
    // ... hiện có ...
    /// Kết quả từng app có trong Plan (kể cả `Skip`, `ManualOnly`). Thiếu trong JSON = rỗng (báo cáo cũ).
    #[serde(default)]
    pub apps: Vec<AppResult>,
}

pub struct AppResult {
    pub app: AppId,
    pub name: String,
    pub outcome: AppOutcome,
    /// Tiếng Việt, một hai câu, dựng từ bảng mã; không chứa chữ in ra của winget.
    pub message: Option<String>,
    /// Mã thoát winget của lần chạy cuối (`i32` của HRESULT), để hỗ trợ tra cứu; `None` nếu không chạy.
    pub exit_code: Option<i32>,
    /// Số lần chạy `winget install` (0 nếu không chạy).
    pub attempts: u32,
    /// Hoàn tác sẽ tự gỡ bản cài này (journal có `AppInstalled` với danh tính bản cài, mục 4.5). `false` với
    /// `Installed*` nghĩa là cài được nhưng không chứng minh được bản cài thuộc lần chuyển: hoàn tác để người dùng gỡ tay.
    #[serde(default)]
    pub reversible: bool,
}

#[serde(rename_all = "snake_case")]
pub enum AppOutcome {
    /// winget trả thành công **và** `list` hậu kiểm thấy app (bảng quyết định mục 4.5; tự hoàn tác được hay không:
    /// `AppResult::reversible`).
    Installed,
    /// Như `Installed` nhưng cần khởi động lại; cài đặt của app vẫn được chép.
    InstalledRebootRequired,
    /// Máy đích đã có app này (cùng scope) trước khi chuyển: không cài, không ghi journal, hoàn tác không gỡ.
    AlreadyInstalled,
    /// Lỗi không thử lại được hoặc hết lượt thử; hậu kiểm thấy chưa cài.
    Failed,
    /// Không xác định được app đã cài hay chưa (quá hạn, hủy, hậu kiểm lỗi). Thành việc làm tay "kiểm tra <app>";
    /// không thử lại, hoàn tác không tự gỡ.
    Uncertain,
    /// `ManualOnly`, `Red`, scope không biết, hoặc máy đích không chạy được winget trong ngữ cảnh cần: việc làm tay.
    Manual,
    /// Người dùng đặt `Skip`.
    Skipped,
}
```

**Ghép mục với app** (giữ ADR 0011: dữ liệu đi theo `selected`): một mục bị **giữ lại** (`ItemResult` `Skipped`, thông báo
"Chưa cài được <app>, cài đặt của app chưa được chép.") khi và chỉ khi mọi app có mục đó trong `components` đều có
`strategy = Reinstall` và không app nào trong số đó ra `Installed*`/`AlreadyInstalled`. Mục không thuộc app nào, hoặc
thuộc ít nhất một app `CopyWhole`/`ManualOnly`, hoặc một app đã cài được, thì áp như mọi mục được chọn. Mỗi app bị giữ mục
có một `ManualTask { app: Some(id) }`. Quy tắc giữ mục này chỉ áp cho app `strategy = Reinstall`; app `CopyWhole`: xem ADR 0014 mục 7. `notes` của app thành `ManualTask` khi app ra `Installed*`/`AlreadyInstalled`
(và cả `ManualOnly`, để người dùng biết phải làm gì).

### 3. Sự kiện từng app (IPC)

```rust
pub enum Event {
    // ... hiện có ...
    /// Máy đích: trạng thái một app trong lúc cài/chép (P4-6). Tổng thể vẫn dùng `Progress { phase: Installing }`
    /// với `done_items`/`total_items` = số app đã xong/sẽ cài.
    App { app: AppId, state: AppState },
}

#[serde(tag = "state", rename_all = "snake_case")]
pub enum AppState {
    Installing { attempt: u32 },
    /// Đang chép `components` của app.
    Applying,
    Done { outcome: AppOutcome },
}
```

`PROTOCOL_VERSION` giữ 1: GUI và agent build cùng nhau (như ADR 0011). `types.ts` của GUI sinh lại.

### 4. Cài trên máy đích (P4-6)

1. **Thứ tự**: planner cài mọi app `Reinstall` trước (pha `Installing`, **tuần tự**), rồi mới áp mục (pha `Applying`).
2. **Ngữ cảnh chạy winget, scope bắt buộc, không hạ scope**:
   - `scope = Machine`: agent chạy (agent là tiến trình nâng quyền **của tài khoản admin** người dùng nhập ở UAC, ADR 0003;
     không phải SYSTEM — CLI winget không hỗ trợ ngữ cảnh SYSTEM; nếu agent chạy dưới SYSTEM thì mọi app thành `Manual`).
     Mọi lệnh có `--scope machine`.
   - `scope = User(sid)`: chạy trong phiên của user đích ánh xạ từ `sid`, không nâng quyền, bằng `UserOp::Winget` (dưới).
     Mọi lệnh có `--scope user`. User đích chưa đăng nhập (không có phiên) ⇒ `Manual`.
   - Không có trình cài cho scope đó, hay trình cài đòi nâng quyền ở scope user ⇒ `Manual`. **Không** thử lại không
     `--scope` (có thể cài nhầm vào hồ sơ admin, hoặc đổi thành cài cho cả máy).
   - `scope = None` ⇒ `Manual`.
3. **Lệnh** (luôn kèm `--id <id> --exact --source winget --accept-source-agreements --disable-interactivity` và `--scope`):
   `list` (dò), `install --silent --accept-package-agreements`, `uninstall --silent` (`--product-code` thay `--id`: mục 4.5).
   Chạy bằng đường dẫn exe tuyệt đối đã phân giải, mảng đối số, không qua shell. Mọi ngữ cảnh chạy (agent và GUI) đều kiểm
   `is_winget_id` ngay trước khi dựng đối số.
   - **Mã winget chưa xác minh**: máy đích so `winget_id` với `winget_id` của quy tắc `AppRecord::rule` và các giá trị
     của `rules/winget-map.json` **trong bộ quy tắc của chính nó**. Không khớp ⇒ mã "chưa xác minh": planner không đề xuất
     `Reinstall`, GUI hiện rõ mã và nhãn "chưa xác minh", không bao giờ tự tích; chỉ cài khi người dùng tự chọn trên máy
     đích (P4-10).
   - **Phân giải `winget.exe`** theo danh tính gói App Installer, không theo `PATH` hay thư mục hiện tại: gói họ
     `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe` đăng ký cho đúng user của ngữ cảnh (API gói, không đọc chữ in ra), lấy
     `winget.exe` trong thư mục cài của gói. Alias `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe` chỉ được nhận khi là
     reparse point AppExecLink trỏ tới đúng họ gói đó. Không thấy ⇒ `WingetUnavailable`/`Manual`. (Chờ thử máy thật.)
   - **Kiểm nguồn trước mỗi lần chạy**, trong từng ngữ cảnh: nguồn tên `winget` phải có `Identifier =
     Microsoft.Winget.Source_8wekyb3d8bbwe`, `Type = Microsoft.PreIndexed.Package`, `Arg =
     https://cdn.winget.microsoft.com/cache`. Lệch (nguồn bị thay, thiếu) hay dữ liệu đọc lỗi ⇒ không chạy, app `Manual`.
     Nguồn dữ liệu: `winget source export` (winget ≥ 1.30 không có cờ ghi ra file, chỉ in JSON ra stdout). Chỉ nhận
     stdout đó khi giải mã **chặt** được thành JSON đúng khuôn (mảng đối tượng có đủ trường), coi như file JSON xuất ra,
     không so chuỗi chữ; giải mã lỗi ⇒ `Manual`. P4-6 làm; chờ thử máy thật trên máy khác ngôn ngữ. Quyết định chỉ bằng mã thoát (AGENTS.md), theo **bảng mã riêng cho từng
   lệnh** ở `tos-apps/src/install.rs`, lấy từ `returnCodes.md` của winget-cli, có test; mã ngoài bảng = lỗi không rõ.
4. **Dò trước khi cài**: ngữ cảnh chạy đọc **ảnh chụp khóa Uninstall** của đúng scope (machine: HKLM 64-bit và
   WOW6432Node; user: HKCU của user đó) — mỗi khóa là một `UninstallEntry` (dưới) — và chạy `list` có scope.
   App coi là **đã có** khi `list` tìm thấy, **hoặc** ảnh chụp có mục khớp app (tên hiển thị khớp `display_match` của quy
   tắc `AppRecord::rule` trên máy đích; không có quy tắc thì khớp tên chuẩn hóa `AppRecord::name`) ⇒ `AlreadyInstalled`,
   không cài. Mã "không tìm thấy" và không mục nào khớp ⇒ cài. Mã khác (nguồn lỗi, quyền) hoặc đọc khóa lỗi ⇒ `Manual`.
5. **Journal hai bước và danh tính bản cài** (không gỡ nhầm app người dùng có sẵn hay tự cài lại):
   - Trước khi chạy `install`: ghi `JournalAction::AppInstallStarted { winget_id, scope }` (flush). Hoàn tác bước này
     **không gỡ gì**; nếu không có `AppInstalled` tương ứng sau nó, báo cáo hoàn tác thêm việc làm tay "Kiểm tra và gỡ
     <app> nếu không cần".
   - Sau khi `install` **thoát bình thường**: chụp lại khóa Uninstall và chạy `list` có scope. Bản cài của lần chuyển =
     các mục **mới** (khóa không có trong ảnh trước) **và khớp app** (như mục 4.4); mục mới không khớp app (installer
     khác chạy cùng lúc) bị bỏ qua. "Mục cũ đổi" = một mục khớp app của ảnh trước bị mất hay đổi `display_version`/
     `last_write` (dấu hiệu nâng cấp tại chỗ). Kết quả theo **bảng quyết định** (`tos-apps/src/install.rs`, có test cho
     từng dòng); mọi tổ hợp mâu thuẫn hay không có trong bảng ⇒ `Uncertain`:

     | Mã thoát `install` | `list` hậu kiểm | Mục mới khớp app | Mục cũ đổi | Kết quả | Journal |
     |---|---|---|---|---|---|
     | thành công (hoặc thành công cần khởi động lại) | thấy | có | không | `Installed*`, `reversible = true` | `AppInstalled` |
     | thành công (…) | thấy | không | bất kỳ | `Installed*`, `reversible = false`, việc làm tay | không |
     | thành công (…) | thấy | có | có | `Installed*`, `reversible = false`, việc làm tay | không |
     | thành công (…) | không thấy / lỗi | bất kỳ | bất kỳ | `Uncertain` | không |
     | lỗi tạm (mạng, tải, trình cài bận) | không thấy | không | không | thử lại (mục 4.6); hết lượt ⇒ `Failed` | không |
     | lỗi khác hay ngoài bảng mã | không thấy | không | không | `Failed` | không |
     | không có trình cài cho scope / đòi nâng quyền | không thấy | không | không | `Manual` | không |
     | mã lỗi bất kỳ (kể cả "đã cài") | thấy, hoặc có mục mới khớp app, hoặc mục cũ đổi | | | `Uncertain` | không |
     | quá hạn, hủy (`exit_code = None`) | không xét | | | `Uncertain` | không |
     | bất kỳ | lỗi (`list` quá hạn, mã khác "thấy"/"không thấy") hoặc đọc khóa lỗi | | | `Uncertain` | không |

   - `JournalAction::AppInstalled` ghi (flush) **danh tính sản phẩm và tiêu chí khớp** lúc cài: `installed` (các
     `UninstallEntry` mới) và `match_names` (các mẫu `display_match` của quy tắc máy đích lúc cài, hoặc tên chuẩn hóa của
     app khi không có quy tắc). Hoàn tác dùng tiêu chí này, không dùng bộ quy tắc lúc hoàn tác (quy tắc có thể đã đổi).
   - Hoàn tác `AppInstalled`: đọc lại khóa Uninstall cùng scope. Chỉ chạy `uninstall` có scope (machine: agent; user:
     phiên user `JournalEntry::user`) khi **mọi** mục trong `installed` còn và **không đổi** (cùng `display_version`,
     cùng `last_write` — người dùng gỡ rồi tự cài lại sẽ đổi thời điểm ghi khóa), **và** không có mục nào khác khớp
     `match_names`. Gỡ theo **mã cụ thể**: `installed` có đúng một mục ⇒ `uninstall --product-code <tên khóa Uninstall>`
     (mã sản phẩm MSI `{GUID}` hoặc tên khóa ARP, là `ProductCode` winget dùng); nhiều mục ⇒ `uninstall --id <id> --exact
     --version <display_version>` khi các mục cùng phiên bản, khác thì việc làm tay. Sau `uninstall`, hậu kiểm các mục đã
     mất. Mọi mục đã mất từ trước ⇒ xong (lặp lại được). Trường hợp khác (còn một phần, đã đổi, có bản khác) ⇒ không gỡ,
     việc làm tay. Mã "không tìm thấy" của `uninstall` chỉ coi là xong khi các mục cũng đã mất.

```rust
/// Một khóa Uninstall, dùng làm danh tính bản cài. Không có bí mật.
pub struct UninstallEntry {
    /// Đường dẫn khóa đầy đủ, ví dụ `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{GUID}`,
    /// `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Uninstall\Zoom`.
    pub key: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub install_location: Option<String>,
    /// Thời điểm ghi khóa cuối (FILETIME, `RegQueryInfoKey`). Chuỗi số trong JSON (vượt 2^53), như `RegData::Qword`.
    #[serde(with = "crate::u64_str")]
    #[schemars(with = "String")]
    pub last_write: u64,
}

pub enum JournalAction {
    // ... hiện có; `AppInstalled { winget_id }` thay bằng: ...
    /// Sắp chạy winget install. Hoàn tác: không làm gì (chỉ báo việc làm tay nếu thiếu `AppInstalled` theo sau).
    AppInstallStarted { winget_id: String, scope: InstallScope },
    /// winget đã cài và hậu kiểm chứng minh các mục Uninstall này là bản cài mới. Hoàn tác = gỡ, theo điều kiện mục 4.5.
    AppInstalled {
        winget_id: String,
        /// Thiếu trong JSON (journal cũ) = `Machine`. Chưa journal nào ghi `AppInstalled` trước ADR này.
        /// Ba trường mới bỏ khi mang giá trị mặc định: dòng journal cũ ghi lại ra đúng dạng cũ (test ADR 0009).
        #[serde(default = "InstallScope::machine", skip_serializing_if = "InstallScope::is_machine")]
        scope: InstallScope,
        /// Rỗng (journal cũ) = không có danh tính: hoàn tác không gỡ.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        installed: Vec<UninstallEntry>,
        /// Tiêu chí khớp app lúc cài (mẫu `display_match` hoặc tên chuẩn hóa). Rỗng (journal cũ) = hoàn tác không gỡ.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        match_names: Vec<String>,
    },
}
```

6. **Thời gian chờ, hủy, thử lại**: mặc định 20 phút một lần chạy. Quá hạn hay `Call::Cancel`: dừng cây tiến trình
   winget, chờ Windows Installer rảnh (mutex `Global\_MSIExecute`, chỉ để tránh chạy chồng, **không** dùng làm bằng chứng
   installer đã xong) tối đa 10 phút, rồi kết quả **luôn là `Uncertain`**: không ghi `AppInstalled`, không thử lại, không
   suy thành công/thất bại từ khóa, việc làm tay "Kiểm tra <app>". Thử lại (tối đa 3 lần, chờ 30 s × lần thử) chỉ khi
   winget **thoát bình thường** với mã lỗi tạm (mạng, tải, trình cài bận) **và** dò lại (mục 4.4) thấy chưa có app; dò
   thấy có ⇒ `Uncertain`. Hoàn tác chờ Installer rảnh trước khi gỡ.
7. **Đóng app trước khi chép cài đặt**: máy đích tra quy tắc `AppRecord::rule` trong bộ quy tắc của chính nó
   (`rules/apps` đi kèm bản cài Transfer OS), lấy danh sách exe từ quy tắc (P4-3 `stop_processes`, kiểm trong
   `AppRule::validate`, cấm tên hệ thống: `explorer.exe`, `svchost.exe`, `winlogon.exe`, `csrss.exe`, `lsass.exe`,
   `dwm.exe`, `services.exe`, `smss.exe`, `wininit.exe`, `sihost.exe`, `taskhostw.exe`, `runtimebroker.exe`). Chỉ đóng tiến
   trình thỏa **cả**: tên khớp; image path nằm dưới thư mục cài của bản vừa cài (`InstallLocation` của khóa Uninstall mới)
   hoặc dưới `%LOCALAPPDATA%\Programs` của user đích; thuộc phiên của user đích (app user) hoặc của user đang chạy GUI (app
   machine). Chỉ **đóng nhẹ** (`WM_CLOSE` tới cửa sổ chính), chờ tối đa 15 giây; không kết thúc cưỡng bức. Còn chạy thì
   vẫn chép, file bị khóa thành `Failed` với hướng dẫn "đóng <app> rồi chạy lại" như mọi file bị khóa.

```rust
pub enum UserOp {
    // ... hiện có (tag `op`) ...
    /// Máy đích: chạy winget trong phiên user này với `--scope user` (app `InstallScope::User`).
    Winget { app: AppId, winget_id: String, action: WingetAction },
}

#[serde(rename_all = "snake_case")]
pub enum WingetAction {
    /// `list` có scope + ảnh chụp khóa Uninstall của HKCU user (mục 4.4; cũng là hậu kiểm sau Install/Uninstall).
    Probe,
    Install,
    Uninstall,
}

pub enum UserTaskOutcome {
    // ... hiện có ...
    /// `Install`/`Uninstall` đã chạy: mã thoát thô (`None` khi bị dừng vì quá hạn hay hủy). Agent phân loại bằng
    /// bảng ở `tos-apps`, rồi gửi `Probe` để hậu kiểm.
    WingetRan { exit_code: Option<i32>, timed_out: bool },
    /// Kết quả `Probe`: mã thoát của `list` (`None` = quá hạn) và ảnh chụp khóa Uninstall
    /// (`None` = đọc khóa lỗi, khác với `Some(vec![])` = không có mục nào).
    WingetProbe { list_exit_code: Option<i32>, entries: Option<Vec<UninstallEntry>> },
    /// Không khởi chạy được winget (không có, không đăng ký App Installer cho user này): tiếng Việt.
    WingetUnavailable { message: String },
}
```

Agent làm đúng các bước này cho app `Machine` trong chính nó (cùng kiểu `UninstallEntry`).

GUI xử lý `UserOp::Winget`: kiểm `winget_id` bằng `is_winget_id`, kiểm phiên đang chạy đúng SID của task, phân giải
`winget.exe` của user theo danh tính gói App Installer và kiểm nguồn `winget` (mục 4.3; sai ⇒ `WingetUnavailable`), dựng
**mảng đối số cố định** theo `action` (mục 4.3), không shell, không nhận dòng lệnh hay cờ tùy ý từ agent. Không log
khung/payload (ADR 0008).

8. **Ánh xạ user**: planner gom thêm SID của các app `Reinstall` có `scope = User(sid)` vào kiểm `CheckCode::TargetAccount`
   (hiện chỉ gom từ mục), để app user không có mục nào vẫn có user đích.

### 5. Kiểm tra trước và cưỡng chế Plan

- **`CheckCode::Winget`** (sau `ProfileCreate`): Plan có app `Reinstall` mà một ngữ cảnh cần (agent cho app machine; phiên
  từng user đích cho app user) không chạy được winget ⇒ `Warning` "N ứng dụng sẽ phải cài tay". Không là `Error`. Dò trong
  từng ngữ cảnh: phiên bản gói App Installer (`Microsoft.DesktopAppInstaller`, đọc phiên bản gói Appx, không đọc chữ in ra)
  ≥ phiên bản tối thiểu ghi trong `tos-apps` (winget ≥ 1.6 — `--scope` cho `list`/`uninstall`); nguồn dùng được = `winget
  search --id Microsoft.DesktopAppInstaller --exact --source winget` trả 0 (có mạng tới nguồn).
- **Cưỡng chế khi nhận Plan** (máy nguồn `set_plan` và máy đích), lỗi `CheckCode::PlanInvalid`:
  `Reinstall` đòi `winget_id`; `CopyWhole` bị cấm khi `blocks` có `Driver`, `System`, `Packaged` (ADR 0014 thêm
  `InstallDirUnmapped`); app `Tier::Red` chỉ nhận `ManualOnly`/`Skip`. Máy đích tự cưỡng chế cả ba (cùng với
  `blocks`↔`tier` trong `check_apps`), không dựa vào việc máy nguồn hay GUI đã lọc.
- "Khác kiến trúc" theo **từng app**: `AppRecord::arch` so với kiến trúc máy đích (agent máy đích tự biết; với
  `Reinstall` winget tự chọn bản đúng kiến trúc nên chỉ cảnh báo cho `CopyWhole` — phần của ADR 0014).
- `AlreadyInstalled` với phiên bản khác: agent đọc `DisplayVersion` của khóa Uninstall đã thấy ở mục 4.4; khác phiên bản
  với `AppRecord::version` thì vẫn chép cài đặt, `AppResult::message` ghi hai phiên bản. Chặn theo phiên bản là việc
  `CopyWhole` (ADR 0014).

### 6. Máy nguồn: `winget export` (P4-1)

`winget export -o <file tạm> --accept-source-agreements --disable-interactivity`, đọc JSON, chỉ lấy gói của nguồn có tên
`winget`; kết quả là `WingetHow::Catalog` (catalog nhận ra app, không chứng minh cài bằng winget). Export chạy trong ngữ
cảnh agent nên chỉ thấy app của máy và của tài khoản chạy agent; app của user khác dựa vào quy tắc và bảng map. Không có
winget ⇒ bỏ nguồn này, không lỗi. `winget.exe` phân giải như mục 4.3 (bên gọi truyền đường dẫn tuyệt đối; không có ⇒ bỏ
nguồn này). Kiểm nguồn bằng chính file export: mỗi phần tử `Sources[]` có `SourceDetails { Name, Identifier, Type,
Argument }`; chỉ nhận mã gói của nguồn khớp đủ bốn trường như mục 4.3; có nguồn tên `winget` mà lệch bất kỳ trường nào ⇒
bỏ cả tập + cảnh báo (nguồn bị thay); thiếu nguồn hay JSON hỏng ⇒ tập rỗng + cảnh báo.

- **File tạm**: thư mục riêng `%TEMP%\TransferOS-export` của tiến trình agent; file tên ngẫu nhiên (128 bit), tạo bằng
  `CREATE_NEW` với DACL đặt **ngay lúc tạo** (chỉ tài khoản agent + SYSTEM + Administrators), không theo reparse point; đọc
  xong xóa ngay. Agent khởi động thì xóa file sót trong thư mục đó (tiến trình chết lần trước). Như bản chép hive ở
  `UserHive::load_copy`.
- **Tác dụng phụ đã biết** (ngoại lệ được ghi rõ của luật "máy nguồn chỉ đọc", lead chính chấp nhận): `winget` cập nhật
  bộ nhớ đệm nguồn và ghi trạng thái chấp nhận điều khoản nguồn (`--accept-source-agreements`) vào hồ sơ của **tài khoản
  chạy agent** (thư mục gói `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe` trong `%LOCALAPPDATA%\Packages`). Không chạm hồ
  sơ user khác, không cài/gỡ gì. Ghi trong báo cáo quét.

### 7. P4-12 không đổi hợp đồng

- Tiến độ từng bước VSS: `Progress { phase: Snapshot, done_items: bước, total_items: số bước, current: nhãn tiếng Việt }`
  (kiểu hiện có). Nhãn do `tos-win` cấp, không chứa đường dẫn.
- File OneDrive chờ tải lên: `Event::Warning` trên máy nguồn (một dòng tóm tắt số file, dung lượng).
- Journal `ShadowID` của đường dự phòng WMI là file riêng của `tos-win` (định dạng nội bộ, không vào `tos-model`);
  bên gọi truyền đường dẫn. **Chờ người dùng quyết; mặc định tắt đường WMI (b).** `tos-win` chỉ dùng WMI khi bên gọi bật
  rõ (`SnapshotOptions::wmi_fallback = Some(đường dẫn journal)`; mặc định `None`). Hai phương án:
  - (a) **Đề xuất**: `%ProgramData%\TransferOS\vss\shadows.json` trên máy nguồn, ngoại lệ hẹp của luật "máy nguồn chỉ
    đọc": **chỉ ghi khi đường COM lỗi và phải dùng WMI**. Thư mục DACL chỉ Administrators + SYSTEM (như journal ADR 0007),
    mở không theo reparse point, khóa file khi ghi (hai phiên không ghi chồng), ghi bền (ghi file tạm + flush + đổi tên),
    flush ID **ngay khi `Create` trả về và trước khi dùng** bản chụp, giữ ID khi xóa bản chụp lỗi, xóa file khi rỗng.
    Cửa sổ rò còn lại: tiến trình chết giữa lúc `Create` trả về và lúc flush ID (mili giây) ⇒ bản chụp sót tới khi Windows
    dọn theo hạn mức shadow storage. Lý do chọn: bản chụp WMI bền (không tự mất khi tiến trình chết như COM).
  - (b) Tắt đường WMI: chỉ dùng COM; COM lỗi ⇒ không có bản chụp, file đang bị khóa bị bỏ qua kèm cảnh báo (như khi
    không chạy admin). Không ghi gì lên máy nguồn; mất khả năng chép PST/SQLite đang mở khi COM lỗi.
  - Loại: không journal mà vẫn dùng WMI (sót bản chụp vài GB khi tiến trình chết, trái ADR 0002); journal trong thư mục gói
    (khi gửi qua mạng không có thư mục gói trên máy nguồn).

### 8. Phiên bản manifest

**`SCHEMA_VERSION` 2 → 3 ngay ở PR M của ADR này**; bên đọc nhận `1..=3` (`MIN_SCHEMA_VERSION` giữ 1). ADR 0014 dùng chung số 3,
không tăng thêm; ADR 0016 lên 4 nếu đổi manifest. (Lead chính quyết, 2026-12-10, thay bản duyệt đầu "giữ 2".)

Lý do: `AppRecord` không `deny_unknown_fields`, nên bản cũ (đọc tới 2) đọc gói ổ rời của bản mới sẽ **âm thầm bỏ**
`blocks`, `scope`, `sensitive`: app bị chặn có thể thành `CopyWhole`, mục nhạy cảm bị tích sẵn. Tăng phiên bản thì bản cũ
từ chối gói 3 rõ ràng (`tos_package::validate`, "phiên bản manifest 3"). Chưa phát hành, nên một lần tăng chung cho 0013
và 0014 là gọn nhất.

Mọi trường mới vẫn có `serde(default)`; thiếu = "không biết" và dẫn tới hành vi an toàn (scope không biết ⇒ việc làm tay;
`winget_match` không biết ⇒ không đề xuất cài lại tự động khi tạo Plan mới), nên gói 1 và 2 vẫn đọc và qua `check_apps`.
Giao thức mạng giữ VERSION 3, `PROTOCOL_VERSION` (IPC) giữ 1.

### 9. Bảo mật (ADR 0008)

Trường mới không chứa bí mật. `exit_code` là số. `message` do agent dựng từ bảng mã, không nối chữ in ra của winget.
Danh sách app đã cài là dữ liệu riêng của người dùng: **log** (tracing, file log, thông báo lỗi) về app chỉ dùng `AppId`,
số đếm (số app, số mục) và mã kết quả (`AppOutcome`, mã thoát, `CheckCode`); không ghi `name`, `winget_id`, `publisher`,
đường dẫn cài, `UninstallEntry` hay nội dung file `export`. Tên app chỉ hiện trên GUI và trong `Report` (dữ liệu của người
dùng, không phải log). `UninstallEntry` chỉ có đường dẫn khóa, tên, phiên bản, thư mục cài, thời điểm ghi; không có giá trị khác của khóa.

## Tương thích

| Thay đổi | Bên cũ gặp bên mới | Cần chuyển đổi |
|---|---|---|
| Trường mới của `AppRecord`, `SCHEMA_VERSION` 3 | gói 1–2: thiếu = không biết, qua `check_apps`; bản cũ gặp gói 3: từ chối rõ ràng | không |
| `Report::apps` | báo cáo cũ: rỗng | không |
| `JournalAction::AppInstalled` thêm `scope`, `installed`, `match_names`; thêm `AppInstallStarted`; kiểu `UninstallEntry` | chưa có journal nào ghi `AppInstalled` | không |
| `Event::App`, `UserOp::Winget`, `UserTaskOutcome::{WingetRan, WingetProbe, WingetUnavailable}` | GUI/agent build cùng nhau | không |
| `CheckCode::Winget` | — | không |

## Việc cài đặt

| Làn | Việc | Task |
|---|---|---|
| M (Lead-P4) | Kiểu mục 1–5, `Manifest::check_apps` + lời gọi trong `tos_package::validate`, `narrowed` lọc `guessed`/`sensitive`, schema `docs/schema/*`, test | ADR 0013 |
| A | `scope`, `arch` (P4-1); `winget_match` (P4-2); `rule`, `notes`, `sensitive`, `stop_processes` trong `AppRule` (P4-3); `guessed` (P4-4); `blocks`, `tier`, `strategy` đề xuất (P4-5); `install.rs`: bảng mã từng lệnh, dựng đối số, chính sách thử lại/hậu kiểm, runner tiêm được (P4-6) | P4-1..P4-6 |
| A | Quy tắc 30 app (P4-7); trình duyệt: bookmark/lịch sử/cài đặt là file theo quy tắc, danh sách tiện ích thành `ManualTask` có link, không chép file mã hóa gắn máy (P4-8); Outlook: PST qua bản chụp VSS, chữ ký, hồ sơ qua khóa registry, **không** chép OST (đồng bộ lại) (P4-9). Không đổi hợp đồng | P4-7..P4-9 |
| W | Collector cây khóa + applier `RegistryKey` (`tos-win/src/regkey.rs`, sao lưu `RegSaveKeyEx`, hoàn tác `RegRestoreKey`, theo hive SID đích). Một cây khóa của quy tắc = **nhiều `RegistryItem`** (mỗi khóa con một mục); áp theo thứ tự cha trước con, hoàn tác theo thứ tự ngược (con trước cha). Đọc tập khóa Uninstall theo scope; P4-12 theo mục 7 (WMI tắt mặc định) | P4-3 (phần W), P4-6, P4-12 |
| C | Planner: pha `Installing`, ghép mục với app (mục 2), `AppResult`, `Event::App`, `CheckCode::Winget`, cưỡng chế Plan (mục 5), ánh xạ user của app; applier gọi `tos-apps::install`; journal hai bước; nối applier `RegistryKey` | P4-6 (sau C-4) |
| U | Sheet app (P4-10): nhãn màu, lý do, `guessed`/`sensitive` không tích, `notes`; hàng app theo `Event::App`; xử lý `UserOp::Winget` theo mục 4.7 | P4-10 (sau C-4) |

**Khóa applier `RegistryKey` từ chối ghi** (kiểm ở chính applier, kể cả với gói tự dựng; so theo cấu trúc đường dẫn,
không phân biệt hoa thường; danh sách là hằng công khai trong `regkey.rs`, ADR 0014 dẫn chiếu):

- toàn bộ `Software\Classes`: HKLM nhánh Native và WOW6432Node, HKCU, hive lớp riêng `HKEY_USERS\<SID>_Classes`
  (ProgID `shell\open\command`, đuôi file, CLSID đều là đường kích hoạt exe; COM/liên kết file đi SettingKind của ADR 0014);
- `HKLM\SYSTEM` (gồm `Services` dưới mọi ControlSet), `HKLM\SAM`, `HKLM\SECURITY`;
- `...\Microsoft\Windows\CurrentVersion\Run`, `RunOnce`, `RunServices*`; mọi khóa `Policies`;
  `...\Image File Execution Options`.

Hai danh sách tách riêng, đều là hằng công khai trong `regkey.rs`:

- **Cấm ghi** (applier, danh sách trên): collector phía nguồn vẫn thu các khóa đó nếu quy tắc chỉ ra; applier từ chối, mục ra
  `ItemStatus::Failed` với thông báo tiếng Việt.
- **Cấm đọc** (collector, kiểm ở chính collector **bất kể quy tắc**): `HKLM\SAM`, `HKLM\SECURITY` và mọi khóa con (so theo
  cấu trúc, không phân biệt hoa thường, cả đường qua `HKEY_LOCAL_MACHINE`); không mở, không `RegSaveKeyEx`. Mục bị từ chối
  không vào manifest, ghi một cảnh báo không kèm đường dẫn.

Test bắt buộc ở làn M: JSON `InstallScope` đúng hai dạng tag kề; `check_apps` từ chối từng ràng buộc mục 1; gói schema 2
cũ (thiếu mọi trường mới, có `winget_id`) đọc được và qua `tos_package::validate`; `narrowed` bỏ chọn một mục `guessed`
vẫn qua `check_apps`; `AppInstalled` cũ (`{winget_id}`) đọc được với `scope = Machine`, `installed`/`match_names` rỗng, ghi lại ra đúng dạng cũ;
`tos_package::validate` nhận manifest 1, 2, 3, từ chối 0 và 4; `check_apps` từ chối `blocks` có `Driver`/`Antivirus`/`MachineLicense` mà `tier ≠ Red`; `UserOp::Winget` tuần tự hóa
được cạnh tag `op` (trường `action`); vòng tuần tự hóa `AppResult`, `Event::App`, `UserTaskOutcome::{WingetRan,
WingetProbe}` (phân biệt `entries: None` với rỗng), `UninstallEntry::last_write` dạng chuỗi; schema sinh lại khớp file.

## Hệ quả

- GUI có đủ dữ liệu cho sheet app mà không suy đoán từ chuỗi `reasons`.
- Hoàn tác chỉ gỡ đúng bản cài do lần chuyển tạo ra (danh tính = khóa Uninstall mới); mọi trường hợp không chắc thành
  việc làm tay, không gỡ.
- App cài cho user được cài đúng hồ sơ user đích; không có đường nào hạ scope.
- Danh sách tiến trình được đóng do bản Transfer OS trên máy đích quyết, không do gói.
- ADR 0014 thêm biến thể vào `AppOutcome`, `AppBlock`, `AppState`, trường vào `AppResult` theo cùng khuôn.

## Phản biện

Codex (`codex exec -s read-only`, 2026-12-10) phản biện bản đầu, 14 ý; đã sửa trong bản này:

| # | Ý | Xử lý |
|---|---|---|
| 1 | Ghi `AppInstalled` trước khi cài có thể gỡ nhầm app người dùng tự cài sau mất điện | Journal hai bước, danh tính = khóa Uninstall mới, hoàn tác chỉ gỡ khi mọi khóa còn (mục 4.5) |
| 2 | Thử lại không `--scope` có thể cài vào hồ sơ admin | Bỏ; không có trình cài cho scope ⇒ `Manual` (mục 4.2) |
| 3 | `list`/`uninstall` không lọc scope | Mọi lệnh có `--scope`; phân biệt "không tìm thấy" với lỗi (mục 4.3, 4.4) |
| 4 | `UserOp::Install` thiếu dò, thiếu lỗi khởi chạy; user của app không vào kiểm ánh xạ | `UserOp::Winget{Probe,Install,Uninstall}`, `WingetUnavailable`, kiểm SID phiên, ánh xạ user của app (mục 4.7, 4.8) |
| 5 | Kill tiến trình theo tên lấy từ gói quá rộng | Bỏ `stop_processes` khỏi gói; quy tắc của máy đích, danh sách cấm, kiểm image path và phiên, chỉ đóng nhẹ (mục 4.7) |
| 6 | Gói cũ bị kiểm loại; scope mặc định `Machine` | `winget_match` một chiều; `scope: Option`, `None` ⇒ `Manual` (mục 1, 8) |
| 7 | `narrowed` làm `guessed ⊄ components`; `Manifest::validate` không tồn tại | `narrowed` lọc cả hai; `check_apps` gọi từ `tos_package::validate` (mục 1) |
| 8 | Giữ mục khi app `Manual` mâu thuẫn ADR 0011, sai với mục dùng chung | Chỉ giữ khi mọi app sở hữu là `Reinstall` và không cái nào cài được (mục 2) |
| 9 | Kiểm winget không chứng minh phiên bản/nguồn; SYSTEM | Phiên bản gói App Installer, `search` có mã thoát, từng ngữ cảnh; SYSTEM ⇒ `Manual` (mục 4.2, 5) |
| 10 | `export` không chứng minh "cài từ winget" | `WingetHow::Catalog`, chỉ nguồn `winget`, ghi rõ giới hạn ngữ cảnh (mục 1, 6) |
| 11 | Dừng winget không bảo đảm installer đã dừng | Chờ `_MSIExecute`, hậu kiểm, `AppOutcome::Uncertain`; bảng mã từng lệnh (mục 4.6) |
| 12 | P5-5 thiếu phiên bản đích, kiến trúc theo app, cưỡng chế | Cưỡng chế Plan, kiến trúc theo app, phiên bản khi `AlreadyInstalled` (mục 5); chặn `CopyWhole` theo phiên bản ở ADR 0014 |
| 13 | `sensitive` không truyền sang gói; thiếu đầu việc P4-7..9; GUI chạy lệnh | `AppRecord::sensitive`; bảng việc P4-7..9; GUI dùng exe đã phân giải + mảng đối số cố định (mục 1, 4.7) |
| 14 | ShadowID chưa khép kín | Hai phương án có điều kiện đầy đủ, nêu cửa sổ rò, để lead chính/người dùng chọn (mục 7) |

Codex vòng 2 (2026-12-10): ý 2, 3, 5–10, 12–14 đủ; còn chặn, đã sửa trong bản này:

| Ý | Xử lý |
|---|---|
| Trường `op` của `UserOp::Winget` trùng tag `op` của `UserOp` | Đổi thành `action: WingetAction` (mục 4.7) |
| "Khóa mới" chưa là danh tính: nâng cấp tại chỗ, người dùng gỡ rồi tự cài lại, installer khác chạy cùng lúc | Dò "đã có" bằng cả ảnh chụp khóa khớp app; chỉ nhận mục mới **khớp app**; không ghi `AppInstalled` nếu mục cũ của app bị mất/đổi; hoàn tác so `display_version` + `last_write` và đòi không có bản khớp app nào khác (mục 4.4, 4.5) |
| Kết quả `UserOp::Winget` thiếu hậu kiểm | `WingetRan` (mã có thể `None`) + `Probe` riêng trả `WingetProbe { list_exit_code, entries: Option<Vec<UninstallEntry>> }` (mục 4.7) |
| Quá hạn/hủy vẫn suy kết quả từ khóa; `_MSIExecute` không chứng minh installer xong | Quá hạn/hủy luôn `Uncertain`, không journal, không thử lại; mutex chỉ để tránh chạy chồng (mục 4.6) |
| `Installed` mà không có journal mâu thuẫn định nghĩa | `AppResult::reversible` tách "cài được" với "tự hoàn tác được" (mục 2) |
| `check_apps` chưa kiểm `AppId` trùng | Thêm (mục 1) |

Codex vòng 3 (2026-12-10): 6 ý vòng 2 đủ; một ý chặn mới — `UninstallEntry::last_write` thiếu `serde(with = "crate::u64_str")` + `schemars(with = "String")` — đã sửa. Không còn ý chặn.

Sau duyệt, phiên điều phối (Agent PM dự án) nêu 10 ý bắt buộc; đã sửa cả 10 trong bản này:

| # | Ý | Xử lý |
|---|---|---|
| 1 | Máy đích phải tự xác minh `winget_id` | So với quy tắc + bảng map của máy đích; không khớp ⇒ "chưa xác minh", không đề xuất, không tự tích (mục 4.3) |
| 2 | Xác minh nguồn `winget` bằng dữ liệu cấu trúc | `winget source export` JSON: tên, `Identifier`, `Type`, `Arg`; lệch ⇒ `Manual` (mục 4.3) |
| 3 | Phân giải `winget.exe` theo danh tính gói | Họ gói App Installer, alias chỉ nhận khi AppExecLink đúng họ gói; không `PATH`/thư mục hiện tại; `is_winget_id` ở mọi ngữ cảnh chạy (mục 4.3) |
| 4 | Đích tự kiểm `blocks`↔`tier` và cưỡng chế chiến lược | `check_apps` thêm ràng buộc; cưỡng chế Plan ở máy đích (mục 1, 5) |
| 5 | Journal lưu danh tính + tiêu chí khớp; gỡ theo mã cụ thể | `AppInstalled::match_names`; `--product-code`/`--version`, hậu kiểm (mục 4.5) |
| 6 | Bảng quyết định mã thoát × dò × đổi khóa; sửa mâu thuẫn `Installed` | Bảng ở mục 4.5, tổ hợp mâu thuẫn ⇒ `Uncertain`; `Installed` đòi `list` thấy app (mục 2) |
| 7 | `SCHEMA_VERSION` 3 chung với 0014 | Lead chính chốt: PR M của 0013 tăng lên 3, 0014 dùng chung (mục 8) |
| 8 | Chính sách log danh sách app; file tạm `export` | Log chỉ `AppId`/số đếm/mã (mục 9); DACL lúc tạo, tên ngẫu nhiên, dọn file sót (mục 6) |
| 9 | Cây khóa = nhiều `RegistryItem`, thứ tự áp/hoàn tác | Bảng việc làn W |
| 10 | WMI tắt mặc định; collector cấm đọc SAM/SECURITY; tách cấm đọc/cấm ghi | Mục 7, danh sách cấm đọc/cấm ghi riêng |
