# ADR 0014 — Ứng dụng tầng B: chép nguyên khối (service, scheduled task, COM, liên kết file, shortcut, chặn, kiểm sau chép)

Trạng thái: đã duyệt · 2026-12-10 · lead chính (đề xuất: Lead-P5) · làn M (+ cài đặt ở làn W, A, C, U) · mã: `crates/tos-model/src/{manifest,plan,apply}.rs`,
`crates/tos-ipc/src/lib.rs`, `docs/schema/`, `crates/tos-win/src/settings/{service,task,shortcut,classes}.rs`,
`crates/tos-win/src/launch.rs`, `crates/tos-apps/src/`, `crates/tos-core/src/planner.rs`

Phụ thuộc: ADR 0013 "ứng dụng tầng A" (Lead-P4). ADR này dùng và thêm biến thể vào `AppBlock`, `AppResult`,
`AppOutcome`, `AppState`, `CheckCode` của ADR 0013. PR cài ADR này vào `tos-model`/`tos-ipc`/`docs/schema` chỉ gộp sau
PR cài ADR 0013, rồi rebase (thứ tự 0013 → 0014 → 0016).

## Bối cảnh

Phase 5 chép nguyên khối những app không cài lại được bằng winget (app nội bộ, portable, bản cũ). Ngoài thư mục cài và
khóa registry, một app Windows còn sống nhờ service, scheduled task, đăng ký COM, liên kết đuôi file, shortcut Start
Menu/Desktop. Hợp đồng hiện tại:

- `ItemKind` chỉ có `File`, `Directory`, `RegistryKey`, `Setting`; `SettingKind` có 13 loại, không loại nào cho các thành
  phần trên.
- `AppRecord` (sau ADR 0013) có `blocks`, `arch`, `notes` nhưng không có exe chính để chạy thử, không
  có runtime cần cài trước.
- `Report.apps` (ADR 0013) chưa có chỗ ghi kết quả chạy thử app (P5-6).
- `ApplyContext` không cho applier biết app nào đang được áp, file nào của app đã chép xong, lần áp nào (để đánh dấu).
- Chưa có applier cho `ItemKind::RegistryKey` (chỉ có `JournalAction::RegistryKey`); tầng A cũng cần (ADR 0013).

Rủi ro chính của dự án là chép nguyên khối làm app hỏng ngầm, và tầng B tạo những thứ **chạy bằng quyền cao** (service
SYSTEM, task, COM). Manifest đến từ máy khác là dữ liệu không tin cậy. ADR này chọn: chỉ tạo mới, không ghi đè; chỉ trỏ
vào file chính lần chuyển này vừa chép cho đúng app đó; chặn khi không chắc; hoàn tác chỉ gỡ thứ còn mang dấu của lần áp;
chạy thử và báo.

## Quyết định

### 1. Không thêm `ItemKind`; thêm 4 `SettingKind`

```rust
pub enum SettingKind {
    // ... 13 loại hiện có ...
    /// Service Win32 của app (không bao giờ là driver). ADR 0014 mục 3.
    Service,
    /// Scheduled task (XML của Task Scheduler). ADR 0014 mục 4.
    ScheduledTask,
    /// Shortcut `.lnk` trong Start Menu hoặc Desktop. ADR 0014 mục 5.
    Shortcut,
    /// Một gốc đăng ký trong `Software\Classes`: CLSID, ProgID, TypeLib hoặc đuôi file. ADR 0014 mục 6.
    ClassRegistration,
}
```

JSON: `service`, `scheduled_task`, `shortcut`, `class_registration`.

Lý do dùng `Setting`: luồng `Setting` đã có payload metadata ≤ `MAX_SETTING_PAYLOAD` (ADR 0010), `Debug` che payload
(ADR 0008), `JournalAction::Setting { kind, name, undo }`, bảng `setting_appliers()` của lõi, mục phiên user qua
`UserOp::Apply`, nhóm hiển thị trong GUI. Biến thể `ItemKind` mới buộc sửa `tos-package::validate`, planner, report,
GUI ở mọi chỗ khớp `ItemKind`.

Phần còn lại của một app tầng B dùng kiểu sẵn có:

| Thành phần | Kiểu mục |
|---|---|
| Thư mục cài | `File`, `Directory` dưới gốc `ProgramFiles`/`ProgramFilesX86` (hoặc `Profile(SID)` cho app cài theo user) |
| Dữ liệu trong `ProgramData`/`AppData` | `File`, `Directory` |
| Khóa `HKLM\SOFTWARE\<Hãng>`, `HKCU\Software\<Hãng>` | `RegistryKey` (applier: xem mục 11) |
| Khóa Uninstall của app | `RegistryKey` |
| Service, task, shortcut, COM, liên kết file | `Setting` với 4 loại mới |

Struct payload/undo của từng loại nằm trong file của loại đó ở `tos-win/src/settings/` (quy ước `settings/mod.rs`), không
vào `tos-model`; mục 3–6 là hợp đồng struct đó phải theo. Applier đọc payload bằng `serde_json::from_value` với
`deny_unknown_fields`; hỏng → `Failed`.

### 2. Quy tắc chung của 4 loại

**2.1 Đường dẫn là `LogicalPath`, đối số là danh sách token.** Exe, DLL, thư mục làm việc, biểu tượng trong payload là
`LogicalPath` (gốc + đường dẫn tương đối, ADR 0001 mục 2). Đối số (`args` của service, action task, shortcut, giá trị
`path` của Classes) là **danh sách token có kiểu**, không phải một chuỗi:

```json
"args":[{"type":"text","value":"-service"},{"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\acme.conf"}}]
```

Collector tách dòng lệnh nguồn theo quy tắc `CommandLineToArgvW`; token là đường dẫn tuyệt đối đổi được sang
`LogicalPath` → token `path`; token **trông như đường dẫn** (chứa `:\`, `:/`, bắt đầu `\\` hoặc `//`, hoặc chứa `%`) mà
không đổi được (ổ khác, mạng, `%SystemRoot%`) → không thu mục đó. Applier giải `path` bằng `ApplyContext::resolve` rồi
**tự dựng** chuỗi lệnh. Exe luôn đặt trong ngoặc kép (đường dẫn Windows không chứa `"`). Mỗi token: rỗng → `""`;
không có dấu cách, tab, `"` → giữ nguyên (`\` là ký tự thường); còn lại → bọc `"…"`, trong đó một dãy n dấu `\` đứng
trước `"` thành 2n+1 dấu `\` rồi `"`, dãy n dấu `\` ở cuối token thành 2n dấu `\` trước ngoặc đóng, `\` khác giữ nguyên
(quy tắc ngược của `CommandLineToArgvW`). Test: token rỗng, đường dẫn có dấu cách kết thúc bằng `\`, `"` sau nhiều `\`;
tách lại phải ra đúng token. Không thay chuỗi thô trong dòng lệnh, không dùng `path_rewrites` cho exe.

**2.2 Chỉ trỏ vào file của chính app, vừa chép xong.** `ApplyContext` thêm (làn M):

```rust
pub struct ApplyContext {
    // ... hiện có ...
    /// `Manifest.package_id` của gói đang áp.
    pub package_id: String,
    /// Ngẫu nhiên (32 hex) cho mỗi lần chạy `start`; dấu sở hữu của thứ applier tạo (mục 2.4).
    pub run_id: String,
    /// Đường dẫn thật (đã chuẩn hóa: tuyệt đối, `\`, giữ nguyên chữ; so theo mục 2.2b) của các file thuộc `components` của **app đang áp**
    /// mà lần chạy này đã ghi xong (`ItemResult` `Done`). Lõi điền trước khi áp các mục `Setting` tầng B của app; rỗng
    /// với mọi mục khác.
    pub app_files: BTreeSet<String>,
    /// Thư mục cài đích của app đang áp (`AppRecord.install_dir` đã giải, chuẩn hóa như trên). `None` với mục khác.
    pub install_dir: Option<String>,
    /// Pha áp (mục 2.10). Mọi mục khác luôn `Create`.
    pub phase: ApplyPhase,
}
#[derive(Default)]
pub enum ApplyPhase { #[default] Create, Activate }
```

**Đường dẫn theo vai trò.** Phạm vi là **`install_dir` của chính app** (không phải "cùng gốc"), kiểm bằng handle mở từng
cấp không đi qua liên kết (`nofollow`): tồn tại, không phải reparse point, nằm dưới `install_dir`.

| Vai trò | Ở đâu | Ràng buộc |
|---|---|---|
| Mã chạy | exe của service/action task/đích shortcut, `InprocServer32`, `LocalServer32`, `shell\…\command` | file trong `app_files`, dưới `install_dir`, **là PE** (đọc header từ handle) |
| Thư viện kiểu | `TypeLib\…\win32`/`win64` | file trong `app_files`, dưới `install_dir`; `.tlb` không cần là PE; là PE thì kiểm kiến trúc (mục 6) |
| Tài nguyên | biểu tượng shortcut, `DefaultIcon` | file trong `app_files`, dưới `install_dir` |
| Thư mục | `working_dir`, `HELPDIR` | thư mục thật dưới `install_dir` (tính cả chính nó) |
| Token đối số `path` | `args` | giải được và tồn tại (phần chạy quyền cao: thêm mục 2.2a) |

Không đạt → `Failed` ("tệp chương trình chưa được chép" / "đường dẫn ngoài thư mục cài"). Hệ quả: payload không thể trỏ vào
exe có sẵn của app khác hay file hệ thống; exe chép lỗi thì không đăng ký gì trỏ vào nó.

**2.2a Phần chạy quyền cao và ACL của cả cây chương trình.** "Phần chạy quyền cao" = mọi service; task có principal
`system`/`local_service`/`network_service`, **hoặc** `user` với `run_level = highest`; COM `scope = machine`. Thêm vào
mục 2.2, với chúng (không đạt → `Manual`, không gọi API tạo):
- `install_dir` phải dưới gốc `ProgramFiles`/`ProgramFilesX86` (không `ProgramData`, không hồ sơ user), kể cả task user
  `highest`;
- exe không phải trình thông dịch/host: tên file (không phân biệt hoa thường) không thuộc `rundll32`, `regsvr32`, `cmd`,
  `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `msiexec`, `conhost`, `wsl`, `bash`, `python*`, `pythonw*`,
  `node`, `java`, `javaw` (`.exe`), kể cả bản đi kèm trong thư mục cài — mã thật chạy là script/tham số, nằm ngoài kiểm PE.
  Đây là **danh sách chặn tối thiểu**, phòng thủ thêm, không đầy đủ (không có `perl`, `ruby`, `php`, `autoit3`…); lớp
  bảo vệ chính là phạm vi `install_dir`, kiểm ACL và nguồn gốc gói (2.9);
- mọi token `path` của `args` dưới `install_dir`; token `text` không trông như đường dẫn (định nghĩa mục 2.1);
- `working_dir` dưới `install_dir`;
- giá trị `Parameters` của service (mục 3) kiểu chuỗi trông như đường dẫn phải đổi được sang `LogicalPath` dưới
  `install_dir` (collector đã đổi, applier kiểm lại).

Giới hạn nói rõ: thứ tự tìm DLL của exe đã nằm trong kiểm ACL cây chương trình (dưới); `PATH` hệ thống và tệp cấu hình mà
app tự đọc từ nơi khác (ngoài `args`/`Parameters`) nằm ngoài phạm vi.

Gốc `ProgramFiles` không chứng minh ACL: file chép sang mang SDDL và chủ sở hữu của máy nguồn (đã đổi SID), có thể cho
`Users` ghi. Trước khi tạo phần chạy quyền cao đầu tiên của một app, applier (qua hàm của làn W, kết quả lõi lưu cho cả
app trong lần chạy) kiểm hai vùng, mở bằng handle không đi qua liên kết:

**Cây chương trình** = thư mục cài đích và **mọi thư mục, file thật bên dưới** (duyệt cây trên máy đích, không chỉ
`app_files`: thư mục con như `plugins\` có thể cho xóa/thay DLL bên trong). Mỗi đối tượng phải:
- DACL không null;
- chủ sở hữu thuộc tập tin cậy `SYSTEM`, `Administrators`, `TrustedInstaller` (chủ sở hữu có quyền ngầm đổi DACL);
- không ACE cho phép nào cấp `FILE_WRITE_DATA`/`FILE_ADD_FILE`, `FILE_APPEND_DATA`/`FILE_ADD_SUBDIRECTORY`,
  `FILE_WRITE_ATTRIBUTES`, `FILE_WRITE_EA`, `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` (hoặc `GENERIC_WRITE`/
  `GENERIC_ALL`) cho SID ngoài tập tin cậy (`CREATOR OWNER` chỉ kế thừa bỏ qua; ACE kế thừa xét như ACE thường).
- Trần duyệt: 100 000 mục; vượt → coi như không đạt.

**Tổ tiên** = các thư mục từ gốc `ProgramFiles`/`ProgramFilesX86` (tính cả gốc) tới cha của thư mục cài. Chỉ xét quyền làm
**thay/đổi tên một thành phần đường dẫn**: DACL không null; chủ sở hữu thuộc tập tin cậy; không ACE cho SID ngoài tập tin
cậy cấp `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`. Quyền tạo file/thư mục mới ở tổ tiên không
xét (không thay được mã có sẵn). Thư mục phía trên gốc `ProgramFiles` (ví dụ `C:\`) không xét: ACL mặc định Windows 11 cho
`Authenticated Users` tạo thư mục ở đó nhưng không thay được `Program Files`.

Một đối tượng không đạt → mọi phần chạy quyền cao của app thành `Manual` ("quyền tệp chương trình cho phép người dùng
thường sửa"); applier **không** tự sửa ACL hay chủ sở hữu. Phần không chạy quyền cao (shortcut, COM `scope = user`, task
user `limited`) không cần kiểm này. Test (làn W): DACL null; chủ sở hữu là user thường; `Users` có quyền sửa trên một DLL con
trong khi exe an toàn; thư mục con `plugins\` cho `Users` `FILE_DELETE_CHILD`; tổ tiên cho `Users` `DELETE`; ACL mặc định
của `C:\` và `C:\Program Files` trên Windows 11 → đạt.

**ACL từ máy nguồn không bao giờ đặt lên gốc dùng chung.** Thành phần của app `CopyWhole` chỉ gồm `install_dir` và mục bên
dưới; mục `Directory`/`File` có đích là tổ tiên của `install_dir` hay chính gốc (`ProgramFiles`…) → kiểm gói từ chối
(mục 10). Applier `Directory` gặp thư mục đích đã có thì không đổi SDDL/chủ sở hữu của nó (yêu cầu với làn C/W, áp cho
mọi gói). **Kiểm trước khi ghi**: planner máy đích, với app có phần chạy quyền cao, xét SDDL của mọi mục dưới
`install_dir` trong manifest (sau khi đổi SID theo `sid_map`) bằng đúng luật "cây chương trình" ở trên; có mục không đạt →
quyết định ngay từ đầu mọi phần chạy quyền cao của app là `Manual` (không chờ chép xong) và thêm vào `CheckCode::CopyBlocked`
(`Warning`, lý do "quyền tệp từ máy cũ cho người dùng thường sửa"). File vẫn chép; kiểm sau khi ghi vẫn chạy (bắt ACE kế
thừa từ máy đích).

**2.2b So tên tệp và đường dẫn (P6-3).** Mọi phép so đường dẫn không phân biệt hoa thường đi qua `tos_model::name`
(Rust thuần), chọn bậc theo hướng sai an toàn của chỗ gọi:
- Quy tắc NTFS (đo trên ổ thật): bảng `$UpCase` ánh xạ **mỗi đơn vị UTF-16 → đúng một đơn vị**, không mở rộng (`ß` ≠
  `SS`, `İ` giữ nguyên), surrogate (kể cả lẻ) giữ nguyên; `u` gấp về `U` khi `U` là chữ hoa một ký tự của `u` **và** chữ
  thường của `U` quay về đúng `u`. Vì vậy Kelvin `\u{212A}`/`K`, `ı`/`I`, `ς`/`Σ`, `ſ`/`S`, `µ`/`Μ`, `ǅ`/`Ǆ` là **khác**;
  `σ`/`Σ`, `ǆ`/`Ǆ`, `ᾀ`/`ᾈ` là **bằng**.
- **Bậc chặt** (`eq_name`, `rel_under`, `path_under`, `strict_key`): chỗ "khớp = cấp lòng tin" (thuộc `app_files`, dưới
  `install_dir`, `install_dir` trong Program Files, exe chính dưới thư mục cài, thu service/task/COM/lối tắt của app ở
  nguồn, khóa tra cứu). Chỉ gấp trong các khối Latin, Hy Lạp, Kirin, Armenia, Latin mở rộng thêm, Hy Lạp mở rộng, Latin
  toàn độ rộng; trừ `NOT_NTFS` (`ϳ` U+03F3/`Ϳ` U+037F). Số cặp và tổng kiểm được ghim bằng test; mọi cặp bằng ⊆
  `CompareStringOrdinal(…, TRUE)` (test toàn BMP ở tos-win) và ⊆ `$UpCase` của ổ hệ thống (test tạo tệp thật). So sai chỉ
  ra "khác" → `Manual`/`NotCopied`/`OutsideInstall`. Quan hệ tương đương, dùng làm khóa được.
- **Bậc lỏng** (`LooseKeys`, `eq_name_loose`, `path_under_loose`, `path_strictly_under_loose`): chỗ "khớp = chặn/giữ
  lại/loại" (`points_into*`, driver trong thư mục cài, `check_apps` đếm/sở hữu/"thành phần là cha", `journal::is_within`,
  trùng đường dẫn và luồng ADS trong gói). Bằng khi một trong ba khóa bằng: `str::to_lowercase`, từng ký tự
  `to_uppercase` một ký tự, từng ký tự `to_lowercase` một ký tự. ⊇ NTFS và ⊇ phép `to_lowercase` cũ, nên không chặn ít
  hơn trước. **Không bắc cầu**: không dùng làm khóa map; phát hiện trùng bằng ba tập. "Hẳn dưới" xét theo số thành phần,
  không bằng "khác nhau ∧ là tiền tố".
- `app_files`, `install_dir` **giữ nguyên chữ** (`service::normalize_file_path` chỉ bỏ `\\?\` và đổi `/` thành `\`).
  Không bao giờ mở chuỗi đã gấp/hạ chữ. `app_files` không nằm trong gói; `app_files` cũ đã hạ chữ Unicode so với tên thật
  theo bậc chặt thì không khớp ở mọi tên mà hạ chữ làm mất thông tin (`kapp.exe` hạ từ `\u{212A}app.exe`, `i̇app` hạ từ
  `İApp`) → `NotCopied`. Bên nhận `app_files` từ tiến trình khác bản (IPC) phải bỏ cả ngữ cảnh.
- `tos-apps::build` (dựng `Manifest.apps` ở nguồn) gọi đúng các hàm mà `check_apps` dùng, không chép riêng.
- **Giới hạn đã biết.** (1) Chỉ cam kết cho ổ format bằng Windows 10/11 (phạm vi dự án là Windows 11): bảng `$UpCase`
  ghi lúc format, ổ cũ hơn có thể thiếu cặp mà bậc chặt gấp; `check_role` vẫn mở đúng đối tượng bằng handle, nên phép so
  chuỗi không phải hàng rào duy nhất. (2) Thư mục bật phân biệt hoa thường (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`, WSL): mọi
  phép so không phân biệt hoa thường ở đó là gộp nhầm; user thường đặt được cờ này trên thư mục mình sở hữu. Việc làn W
  (guard từ chối khi thư mục cài hay tổ tiên có cờ) là **điều kiện chặn trước khi gỡ `tier_b::not_ready`** trong sản phẩm.

**2.3 Chỉ tạo mới; phân biệt "đã giống" với "xung đột".** Thứ cùng tên đã có trên máy đích thì không sửa, không ghi
bản ghi nhận sở hữu (riêng xung đột phát hiện lúc áp ghi bản ghi bảo vệ, dưới), không đi qua pha `Activate`, và applier xếp loại:
- **Đã giống** (`AlreadyEquivalent`) → `Skipped` ("máy mới đã có, giống"), tính như đạt khi tổng hợp `AppOutcome` (mục 8).
  Chỉ cho thứ có sẵn **không tham chiếu thư mục cài** (hoàn tác không phải giữ gì cho nó): gốc Classes không có giá trị
  `path` mà mọi khóa/giá trị của payload có mặt với dữ liệu trùng; shortcut (file đã có, không chạy quyền cao, luôn coi là
  giống — xóa file của app chỉ làm nó hỏng như trước khi chuyển).
- **Xung đột** (`Conflict`) → `Manual` ("máy mới đã có … cùng tên"); app thành `CopiedPartly`; mọi thứ phụ thuộc nó
  (service phụ thuộc, pha bật mục 2.10) bị chặn như thiếu phụ thuộc. **Service và task cùng tên luôn là xung đột**, gốc
  Classes có giá trị `path` cũng vậy: chúng trỏ vào thư mục cài, mà thư mục cài đích chưa tồn tại trước lần chuyển (mục 7),
  nên thứ có sẵn đó là đồ sót lại hoặc của bên khác, không phải bản tương đương.

Để xung đột không làm hỏng hoàn tác: (a) planner máy đích kiểm **trước khi chép** — service, task hay gốc Classes có giá
trị `path` cùng tên với một mục của app đã có trên máy đích → app bị chặn "Đã có trên máy đích" (mục 7), không chép file
nào; (b) còn lại ca bên khác tạo đúng lúc giữa kiểm trước và áp: applier gặp xung đột lúc áp (bước "đã có" hoặc lỗi "đã
tồn tại" khi tạo) ghi **bản ghi bảo vệ** `{"guard": tên, "install_dir"}` (không nhận sở hữu, `undo` không bao giờ xóa
gì): `undo` của nó mở đối tượng theo tên — không còn hoặc không trỏ vào thư mục cài → `Ok`; xác minh được còn trỏ vào →
`UndoBlocked` loại "không chứng minh được sở hữu"; lỗi khi mở/truy vấn → `UndoBlocked` loại "lỗi khi kiểm/gỡ" kèm mã lỗi
(cả hai giữ `keep = [install_dir]`). Bản ghi bảo vệ mới hơn các bản ghi file của app nên chạy trước
chúng khi hoàn tác. Pha `Activate` không đụng đối tượng có sẵn; nó có tự chạy hay không là việc của chính nó (ghi trong
`ManualTask` xung đột).

Riêng đuôi file: mục 6.

**2.4 Dấu sở hữu và hoàn tác.** Mỗi thứ applier tạo mang dấu `TransferOS:<run_id>` ở chỗ Windows cho phép (mục 3–6), ghi
vào `undo` trước khi tạo. `undo` chỉ gỡ khi dấu còn khớp. Dấu không khớp hoặc mất: thứ đó **không trỏ vào thư mục cài**
của app → không đụng, `Ok`, `tracing::warn!` theo tên; **có trỏ vào** (không chứng minh được của ai mà đang dùng file sắp bị
gỡ) → `UndoBlocked` (dưới). Vì vậy bản ghi `undo` của service/task mang thêm `install_dir`. Nguyên tắc chung: nhánh
nào **không chứng minh được** đối tượng đã biến mất hoặc không còn trỏ vào thư mục cài (kể cả lỗi khi mở, truy vấn, dừng,
xóa) → `UndoBlocked` giữ thư mục cài, không bao giờ là `Err` thường. Thứ được tạo bằng nhiều bước (thư mục task, thư mục Start Menu, khóa con) ghi **một
bản ghi journal riêng cho mỗi bước tạo, trước bước đó** (journal không có thao tác sửa bản ghi). `undo()` lặp lại được:
thứ đã không còn → `Ok`.

**Hoàn tác giữ đường dẫn đang dùng (đổi hợp đồng, PR M + C).** Lõi hiện chạy tiếp các bản ghi khác khi một `undo` lỗi
(`FileJournal::rollback`); giữ nguyên hành vi đó, chỉ thu hẹp phần bị giữ. `ModelError` thêm biến thể

```rust
/// `undo` không gỡ được vì thứ còn sống đang dùng các đường dẫn này (tuyệt đối, đã chuẩn hóa).
#[error("{reason}")]
UndoBlocked { reason: String, keep: Vec<PathBuf> },
```

Applier tầng B trả `UndoBlocked` với `keep = [install_dir]` (ghi sẵn trong `undo` của bản ghi) theo nguyên tắc trên
(mục 3, 4). `reason` nói **nguyên nhân và cách gỡ kẹt**, ba loại:
- **còn chạy** ("dịch vụ/tác vụ X còn chạy: dừng nó rồi chạy lại hoàn tác");
- **không chứng minh được sở hữu** ("dịch vụ/tác vụ X trỏ vào thư mục của <app> nhưng không mang dấu của Transfer OS: tự
  kiểm tra và xóa nó nếu không cần, rồi chạy lại hoàn tác") — người dùng xóa xong thì lần chạy lại thấy "không còn" → `Ok`;
- **lỗi khi kiểm/gỡ** ("không <thao tác> được dịch vụ/tác vụ X: <mã lỗi Win32/HRESULT>; kiểm tra rồi chạy lại hoàn tác"),
  dùng khi một lời gọi API lỗi mà chưa biết đối tượng còn chạy hay của ai; không khẳng định nguyên nhân khác.

Lõi (`FileJournal::rollback`, `undo_step`) khớp `ModelError::UndoBlocked` **trước khi** đổi lỗi thành chuỗi, gom `keep`
theo thứ tự ngược journal. `keep` chỉ chặn bốn hành động file: với mỗi bản ghi **cũ hơn** bản ghi đã chặn có
`JournalAction::{FileCreated, FileReplaced, DirCreated, DirMetadataChanged}` mà đường dẫn nằm dưới (hoặc bằng) một `keep`
→ không gọi `undo`, ghi lỗi "giữ <đường dẫn> vì <tên> còn dùng". Mọi bản ghi khác vẫn gọi `undo` bình thường, kể cả
`Setting` tầng B khác cùng thư mục cài (chúng tự kiểm dấu và trạng thái, có thể trả thêm `keep`): ví dụ service A phụ
thuộc B, A không dừng được thì B vẫn được thử dừng/gỡ. Cuối cùng báo "hoàn tác chưa xong" kèm từng `reason`, journal giữ
nguyên để chạy lại (như hiện tại khi có lỗi; `ProfileCreated` giữ như ADR 0009). Lý do không dừng toàn bộ: dữ liệu, cài
đặt, app khác không phụ thuộc thứ đang chạy vẫn phải gỡ được.

**Phép "trỏ vào thư mục cài"** (ImagePath của service, exe/thư mục làm việc/token `path` của action task, giá trị `path`
của gốc Classes, dùng ở mục 2.3, 2.4, 3, 4, 6) do một hàm chung của W0 (`guard.rs`) làm, cùng cách chuẩn hóa với kiểm đường
dẫn mục 2.2: tách dòng lệnh theo `CommandLineToArgvW`, giải biến môi trường, bỏ tiền tố `\\?\`, mở rộng tên ngắn 8.3
(`GetLongPathNameW`; phần chưa tồn tại thì mở rộng phần cha có thật), so **không phân biệt hoa thường theo thành phần
đường dẫn** (không so tiền tố chuỗi: `C:\App` không chứa `C:\App2`). Không tách hay chuẩn hóa được → coi như **có trỏ
vào** (`UndoBlocked` loại "không chứng minh được sở hữu"), không bao giờ coi là của bên khác rồi `Ok`. Test (W0): khác
hoa/thường, tên 8.3, `C:\App` với `C:\App2`, ImagePath không tách được, có `\\?\`, có `%ProgramFiles%`.

**2.5 Máy nguồn chỉ đọc.** SCM mở với `SC_MANAGER_ENUMERATE_SERVICE`, service với `SERVICE_QUERY_CONFIG`; Task Scheduler
chỉ `GetFolder`/`GetFolders`/`GetTasks`/`get_Xml`; `.lnk` đọc từ bản chụp bằng `IPersistFile::Load(STGM_READ)` và **không**
gọi `IShellLink::Resolve`; registry `KEY_READ`. Không gọi và không đọc chữ in ra của `sc.exe`/`schtasks.exe`.

**2.6 Trần payload.** Collector đo `serde_json::to_vec(&payload).len()` của **payload hoàn chỉnh**; > `MAX_SETTING_PAYLOAD`
→ không đưa mục vào gói, trả kèm tên để P5-1 ghi vào `AppRecord.notes` ("Tạo lại tác vụ … bằng tay").

**2.7 Bí mật (ADR 0008).** XML task, đối số lệnh, giá trị registry có thể chứa token. Struct payload/undo của 4 loại viết
`Debug` tay che các trường đó (có test với bí mật giả). Không đưa chúng vào log, `ItemResult::message`, `ManualTask`,
`AppResult::message`. Log chỉ `ItemId`, `SettingKind`, `name`.

**2.8 Collector theo ngữ cảnh.** `Collector::context()` cố định, nên loại có cả mục máy và mục user (shortcut, classes)
có hai collector (`…MachineCollector` `Admin`, `…UserCollector` `User`), như font.

**2.9 Nguồn gốc gói.** Kiểm ACL (2.2a) chỉ chống người dùng thường sửa file **sau khi chép**, không chống chính gói bị
làm giả: gói **không mã hóa** trên ổ rời hoặc thư mục đồng bộ thì ai cầm ổ cũng dựng được, và phần chạy quyền cao là đường
chạy mã bằng `SYSTEM`. Vì vậy phần chạy quyền cao (định nghĩa ở 2.2a) chỉ được tự tạo khi gói đến:
- qua đường mạng đã ghép đôi (TLS + mã 6 số, ADR 0004, 0011), **hoặc**
- là gói mã hóa đã `unlock` thành công (ADR 0015; mở bằng `open_encrypted`, `PackageReady.encrypted = true`).

Gói không mã hóa nhập từ ổ rời hay thư mục đồng bộ (`ImportFrom` không mật khẩu) → các mục đó thành `Manual` ("gói không mã
hóa: không tự tạo dịch vụ/tác vụ chạy quyền cao"), không gọi applier; phần không chạy quyền cao vẫn áp; `AppOutcome` theo
mục 8 (`CopiedPartly`). Đây là kiểm ở lõi (làn C). Nguồn gốc do **bên mở gói đặt**, không suy từ gói hay thư mục: kiểu
nội bộ của lõi `PackageOrigin { Paired, EncryptedFile, PlainFile }`; `Paired` chỉ khi chính agent này vừa nhận gói qua
`NetReceiver` đã ghép đôi trong phiên (không suy từ thư mục `incoming\`); `EncryptedFile` khi
`PackageReader::encrypted()` (ADR 0015, P6-2a: theo hàm dựng đã dùng, `open_encrypted`) là đúng; còn lại `PlainFile`.
Giới hạn nói rõ: "mã hóa" chỉ chứng minh người tạo gói biết mật khẩu người dùng vừa gõ, không chứng minh danh tính máy
nguồn; mật khẩu yếu thì người có ổ dò offline được rồi tự làm gói. Chấp nhận cho ranh giới tự tạo/làm tay này. Để lõi không phải hiểu payload, làn W cung cấp
`tos_win::settings::runs_elevated(&SettingItem) -> bool` (service: luôn đúng; task: principal tài khoản máy hoặc
`run_level = highest`; class: `scope = machine`; shortcut: sai; payload hỏng → đúng). ADR 0015 mặc định mã hóa khi xuất ra ổ
rời nên luồng thường không bị ảnh hưởng; `--no-encrypt` (ADR 0015) thì app có phần chạy quyền cao phải làm tay một phần.

**2.10 Hai pha: tạo ở trạng thái tắt, rồi bật.** Service và task được tạo **không chạy được** (pha `Create`: service
`start = disabled`, task `Enabled = FALSE`) và chỉ bật ở pha `Activate`, lõi gọi lại applier của đúng mục đó với
`ctx.phase = Activate` sau khi xong pha `Create` của cả app. Lõi bật khi **mọi** thành phần thực thi của app là `Done`
hoặc đã giống (mục 2.3) và cổng mục 8 mở; không thì không bật gì của app, mỗi service/task thành `Manual` ("đã tạo ở trạng
thái tắt, bật sau khi kiểm tra"). Pha `Activate` không ghi journal (hoàn tác pha `Create` gỡ cả thứ đã bật); lỗi →
`ItemResult` của mục đổi thành `Failed` ("đã tạo nhưng chưa bật được"), app `CopiedPartly`. Classes và shortcut không có
pha bật.

**Phụ thuộc.** Lõi dựng đồ thị `dependencies` giữa các service trong gói, sắp topo cho cả hai pha (tạo và bật phụ thuộc
trước). Có chu trình → mọi service trong chu trình `Failed`. Phụ thuộc không có trên máy đích và không có trong gói, hoặc
có trong gói nhưng bị bỏ chọn, `Failed`, `Manual` hay xung đột → service phụ thuộc thành `Manual`, không tạo. Task được bật
sau mọi service của app.

### 3. `service`

`SettingItem.name` = tên service (tên khóa dưới `Services`). `owner = None`, `context = Admin`.

```json
{"name":"AcmeSync","display_name":"Acme Sync Service","description":"Đồng bộ dữ liệu Acme",
 "service_type":"own_process","start":"auto_delayed","error_control":"normal",
 "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},"args":[{"type":"text","value":"-service"}],
 "load_order_group":null,"dependencies":["Tcpip"],
 "account":{"kind":"local_system"},"sid_type":"unrestricted","required_privileges":[],
 "parameters":[{"name":"Port","data":{"type":"dword","value":8080}}],"parameters_truncated":false}
```

- `service_type`: `own_process` | `share_process`. Collector **không bao giờ** thu driver (type 1, 2); có hàm riêng liệt kê
  driver có ImagePath trong thư mục cài cho `AppBlock::Driver` (mục 7). `share_process` chỉ khi exe host nằm trong thư
  mục cài; service trong `svchost.exe` không thu.
- `start`: `auto` | `auto_delayed` | `demand` | `disabled`.
- `account.kind`: `local_system` | `local_service` | `network_service` | `virtual` (`NT SERVICE\<tên>`) | `user` (kèm
  `account`). Mật khẩu không đọc được → `user` thì applier trả `Manual`, không tạo bằng tài khoản khác.
- `dependencies`: tên service; tên bắt đầu bằng `+` là nhóm (nhóm phải có trên máy đích, không thì `Manual`). Thứ tự,
  chu trình, phụ thuộc thiếu: mục 2.10.
- `parameters`: giá trị trực tiếp của `Services\<tên>\Parameters`; có khóa con → `parameters_truncated = true`, applier
  thêm câu nhắc vào `message`. Không chép `FailureActions`, `Security`, trigger: `message` ghi rõ.

Applier (`Admin`), pha `Create`:
1. Kiểm payload; giải `exe`, `args` (mục 2.1, 2.2, 2.2a); dựng dòng lệnh.
2. `OpenServiceW(name)` có → `Manual` (xung đột, mục 2.3).
3. Journal `undo = {"name", "marker": "TransferOS:<run_id>", "install_dir"}`.
4. `CreateServiceW` với **`SERVICE_DISABLED`** (bất kể `start` của payload), lệnh đã dựng, mật khẩu null. Lỗi
   `ERROR_SERVICE_EXISTS` (bên khác tạo giữa bước 2 và 4) → `Manual` (xung đột).
5. Ghi dấu: giá trị `TransferOSMarker` (REG_SZ = marker) vào khóa `HKLM\SYSTEM\CurrentControlSet\Services\<tên>` (SCM bỏ
   qua giá trị lạ). Rồi `ChangeServiceConfig2W` (mô tả, delayed auto-start, SID type, required privileges), `Parameters`.

Pha `Activate`: service còn mang đúng marker → `ChangeServiceConfigW(dwStartType = start của payload)` (bỏ qua khi
`start = disabled`); marker không khớp → `Failed`. **Không khởi động** service ở pha nào (chạy khi khởi động lại hoặc người
dùng bật).

`undo` (mọi lỗi API ở bất kỳ bước nào → `UndoBlocked { keep: [install_dir] }`, mục 2.4):
- `OpenServiceW` trả `ERROR_SERVICE_DOES_NOT_EXIST` → `Ok`;
- dấu mất/không khớp, `ImagePath` không trỏ vào thư mục cài → của bên khác, `Ok`, `tracing::warn!`;
- dấu mất/không khớp, `ImagePath` trỏ vào thư mục cài → `UndoBlocked` loại "không chứng minh được sở hữu". Gồm cả ca mất
  điện giữa bước 4 và 5 (service vừa tạo chưa kịp mang dấu): không suy sở hữu từ dòng lệnh hay `disabled`, vì bên khác có
  thể tạo đúng như thế giữa bước 3 và 4; người dùng xóa bằng tay rồi chạy lại;
- dấu khớp → nếu đang chạy/`STOP_PENDING`: `ControlService(STOP)`, chờ `STOPPED` tối đa 30 giây; còn chạy (ví dụ service
  phụ thuộc đang chạy) → `UndoBlocked` loại "còn chạy". Đã dừng → `DeleteService`, đóng handle, rồi mở lại
  (`SERVICE_QUERY_STATUS`): `ERROR_SERVICE_DOES_NOT_EXIST` → `Ok`; mở được → truy vấn trạng thái, `STOPPED` → `Ok` (SCM gỡ
  hẳn khi handle cuối đóng), khác → `UndoBlocked` loại "còn chạy"; `ERROR_SERVICE_MARKED_FOR_DELETE` hay lỗi khác (không
  có handle để xác minh) → `UndoBlocked` loại "lỗi khi kiểm/gỡ". Chạy lại khi service đã đánh dấu xóa: bước mở đầu tiên
  cũng theo ba nhánh này.

### 4. `scheduled_task`

`SettingItem.name` = đường dẫn task, ví dụ `\Acme\Acme Updater`. `context = Admin`. `owner` = SID nguồn nếu principal là
user trong `Manifest.users`, ngược lại `None`.

```json
{"path":"\\Acme\\Acme Updater","xml":"<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task …>…</Task>",
 "principal":{"kind":"user","sid":"S-1-5-21-1-2-3-1001"},"logon_type":"interactive_token","run_level":"limited",
 "enabled":true,
 "actions":[{"exe":{"root":{"kind":"program_files"},"rel":"Acme\\update.exe"},"args":[{"type":"text","value":"/silent"}],
              "working_dir":null}]}
```

- `xml`: `IRegisteredTask::get_Xml`. Là nguồn sự thật cho trigger, setting; `principal`, `logon_type`, `run_level`,
  `enabled`, `actions` là bản collector rút ra từ chính XML đó (để GUI hiện và để applier đối chiếu).
- Collector: duyệt đệ quy `GetFolders` từ `\`, `GetTasks(TASK_ENUM_HIDDEN)`, bỏ cây `\Microsoft\` (không phân biệt hoa
  thường). Chỉ thu task mà **mọi** action là `Exec` và mọi exe nằm trong thư mục cài (P5-1 lọc tiếp theo app). Task có
  `ComHandler`, `SendEmail`, `ShowMessage` → không thu.
- `principal.kind`: `user` (kèm `sid`) | `system` | `local_service` | `network_service`. `group` không thu (P5-1 ghi
  `notes`).
- `logon_type` chấp nhận: `interactive_token`, `s4u` (với `user`), `service_account` (với 3 tài khoản máy). Task
  `password` (chạy cả khi đăng xuất, mật khẩu không chuyển được) → collector vẫn thu nhưng applier trả `Manual` ("tạo lại
  tác vụ và nhập mật khẩu"); không tự hạ xuống `interactive_token` (đổi hành vi ngầm).

Applier (`Admin`, COM `ITaskService`):
1. Kiểm payload: `path` bắt đầu `\`, không `..`, không thuộc `\Microsoft\`.
2. Task cùng `path` có → `Manual` (xung đột, mục 2.3).
3. `NewTask` + `ITaskDefinition::put_XmlText(xml)`. Đọc lại từ definition: mọi action phải là `IExecAction`, principal/
   logon type/run level/số action phải **khớp** payload; lệch → `Failed` (không tin metadata riêng).
4. Ghi lại qua COM (không sửa chuỗi XML): mỗi `IExecAction` đặt `Path`/`Arguments`/`WorkingDirectory` từ `actions` đã giải
   (mục 2.1, 2.2; phần chạy quyền cao thêm 2.2a); `IPrincipal::put_UserId` = SID đích theo `ctx.sid_map` (thiếu → `Failed`); mọi trigger có `UserId`
   (`LogonTrigger`, `SessionStateChangeTrigger`) cũng ánh xạ (thiếu → `Failed`); `IRegistrationInfo::put_Source(
   "TransferOS:<run_id>")`.
5. Thư mục task chưa có: mỗi cấp một bản ghi journal `{"folder": "\\Acme", "marker"}` rồi `CreateFolder` (mục 2.4).
6. Journal `undo = {"path", "marker", "install_dir"}`.
7. Đặt `ITaskSettings::put_Enabled(FALSE)` rồi `RegisterTaskDefinition(path, def, TASK_CREATE |
   TASK_IGNORE_REGISTRATION_TRIGGERS, user, password = null, logon)`, với `user` = SID đích (`user`) hoặc tên tài khoản máy
   tường minh (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`). Task đăng ký ở trạng thái **tắt** nên không trigger nào
   (kể cả time trigger) chạy giữa chừng. Mã thành công kèm cảnh báo (ví dụ `SCHED_S_BATCH_LOGON_PROBLEM` với `s4u`) →
   `Done` kèm `message`. Lỗi "đã có" (bên khác tạo giữa bước 2 và 7) → `Manual` (xung đột).

Pha `Activate` (mục 2.10): `enabled = true` ở máy nguồn và task còn `Source` = marker → `IRegisteredTask::put_Enabled(TRUE)`;
`Source` khác → `Failed`. Không cần bản ghi riêng: hoàn tác xóa cả task.

`undo` (mọi lỗi COM ở bất kỳ bước nào → `UndoBlocked { keep: [install_dir] }`, mục 2.4): task không còn → `Ok`.
`Source` khác marker: không action nào trỏ vào thư mục cài → `Ok`, không đụng; có → `UndoBlocked` loại "không chứng minh
được sở hữu". `Source` khớp: `put_Enabled(FALSE)` (chặn lần chạy mới), `IRegisteredTask::Stop`, chờ `GetInstances` rỗng tối
đa 30 giây; còn instance → `UndoBlocked` loại "còn chạy"; rỗng → `DeleteTask`. Bản ghi thư mục: thư mục còn,
rỗng và do lần chạy này tạo (có bản ghi) → `DeleteFolder`; còn task → giữ.

**Đo V-A4.2 (T14s, 2027-01-01, quan sát một lần):** `IRegisteredTask` lấy trước đó làm việc theo đường dẫn, không theo
đối tượng: task cùng đường dẫn bị xóa rồi đăng ký lại thì lệnh trên đối tượng cũ (`Enabled = $false`, `Stop(0)`) tác động
lên task mới. Applier vì vậy đọc lại `Source` sau mỗi lệnh ghi; task bị thay ngay trước một lệnh ghi vẫn nhận lệnh đó
(R-P5-19). Ngoại lệ của quy tắc `Source` khác marker ở trên, trong `undo`:
- khác ngay lúc mở (trước mọi lệnh ghi) → xét thư mục cài như trên: không trỏ vào → `Ok`, trỏ vào → `UndoBlocked`;
- khác ở lần đọc lại sau `put_Enabled(FALSE)` hay `Stop` → luôn `UndoBlocked`, không ghi tiếp, vì lệnh vừa gửi có thể
  đã rơi vào task mới. Chạy lại hoàn tác thì lần mở đầu theo quy tắc lúc mở. Task không còn ở lần đọc lại → `Ok`.

Pha `Activate`: đọc lại sau `put_Enabled(TRUE)`; `Source` khác hoặc task không còn → `Failed`.

### 5. `shortcut`

`SettingItem.name` = đường dẫn tương đối trong vị trí, ví dụ `Acme\Acme.lnk`.

```json
{"location":"user_start_menu","rel":"Acme\\Acme.lnk",
 "target":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"arguments":[],
 "working_dir":{"root":{"kind":"program_files"},"rel":"Acme"},
 "icon":{"path":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"index":0},
 "description":"Acme","show_cmd":1,"hotkey":0,"app_user_model_id":null}
```

- `location`: `user_start_menu` (`FOLDERID_Programs`), `user_desktop` (`FOLDERID_Desktop`), `common_start_menu`
  (`FOLDERID_CommonPrograms`), `common_desktop` (`FOLDERID_PublicDesktop`). `user_*` → `owner` = SID nguồn,
  `context = User` (giải bằng `SHGetKnownFolderPath` trong phiên user đích nên Desktop chuyển OneDrive vẫn đúng);
  `common_*` → `owner = None`, `context = Admin`.
- `rel`: kiểm như `LogicalPath::rel`, kết thúc `.lnk`. `target`, `icon.path`, `working_dir`, `arguments` (token, mục
  2.1) theo bảng vai trò mục 2.2.
- Không thu shortcut trỏ URL hay mục shell không phải file. Ghim taskbar, ô Start Win11 (`start2.bin`) không chuyển: việc
  làm tay.

Applier:
1. Kiểm payload, giải vị trí và đường dẫn.
2. File đích có → `Skipped` (mục 2.3: shortcut luôn coi là đã giống).
3. Thư mục cha còn thiếu: mỗi cấp một bản ghi journal `{"dir": …}` rồi tạo (mở từng cấp bằng `nofollow`).
4. Dựng `.lnk` bằng `IShellLinkW` + `IPersistFile::Save` vào file do `Journal::reserve_backup()` cấp, flush, băm blake3.
5. Journal `undo = {"path", "temp": "<thư mục đích>\\~tos-<run_id>.lnk.tmp", "blake3"}`.
6. Chép vào `temp` (`CREATE_NEW`), flush, rồi đổi tên `temp` → `path` không ghi đè (`MoveFileExW` không
   `REPLACE_EXISTING`); đích vừa xuất hiện → xóa `temp`, `Skipped`.

Thứ tự bước 5–6 là **bản ghi trước, rồi `CREATE_NEW` file tạm** (quy tắc "bản ghi trước mỗi bước tạo").

`undo`: `temp` còn → mở bằng `nofollow`, băm từ chính handle, xóa qua handle chỉ khi **rỗng hoặc đúng băm** `.lnk`;
khác thì giữ. **Ca dư được chấp nhận:** file `~tos-<run_id>.lnk.tmp` rỗng hay giống hệt từng byte bản `.lnk` bị xóa kể
cả khi do bên khác tạo (ví dụ đã có sẵn lúc `CREATE_NEW`, hay xuất hiện sau bản ghi khi mất điện). Lý do: không mất dữ
liệu (rỗng, hay đúng bản Transfer OS); xóa qua handle `nofollow` nên không bị chuyển hướng sang chỗ khác; ở nhánh
`common_*`, thư mục vị trí chỉ admin ghi được. `path` còn và băm khớp → xóa. Băm khớp nghĩa là "nội dung vẫn là bản Transfer OS đã tạo":
xóa một shortcut người dùng tạo lại giống hệt từng byte được chấp nhận (không mất dữ liệu). Bản ghi thư mục: còn và rỗng
→ xóa (sâu trước). `temp` đã có lúc `CREATE_NEW` → `Failed`, không ghi gì vào file đó.

Thư mục vị trí (đường dẫn `SHGetKnownFolderPath` lúc áp, ghi trong bản ghi) mở từ gốc ổ, từng cấp không đi theo liên
kết, cả lúc áp lẫn lúc hoàn tác; cấp nào là liên kết tên (junction, symlink, mount point: reparse tag có bit name
surrogate), kể cả chính thư mục vị trí → không đi qua. Reparse point không chuyển hướng (thư mục OneDrive Files
On-Demand) được nhận.

**Giới hạn đã biết:** máy có hồ sơ user hay Desktop đi qua junction thật (ví dụ `C:\Users` là junction sang ổ khác,
hoặc Desktop chuyển hướng bằng junction thủ công) nhận `Failed` cho shortcut ở vị trí đó, thông báo "thư mục vị trí là
liên kết" (không kèm đường dẫn). Đây là hướng an toàn: không ghi hay xóa xuyên qua liên kết.
Nếu một thư mục cha bị dời đi (đổi tên, chuyển chỗ) giữa chừng thì shortcut nằm ở thư mục đã dời: mọi thao tác đi tới
đúng đối tượng đã mở theo handle nên không ghi hay xóa nhầm đối tượng khác. Đây cũng là giới hạn được chấp nhận.

### 6. `class_registration` (đăng ký COM và liên kết đuôi file)

Một mục = một gốc dưới `Software\Classes` kèm khóa con **trong bảng cho phép** của loại gốc.
`SettingItem.name` = tên gốc, ví dụ `.acme`, `Acme.Document.1`, `CLSID\{…}`.

```json
{"scope":"machine","view":"native","class":"clsid","root":"CLSID\\{01234567-89AB-CDEF-0123-456789ABCDEF}",
 "keys":[{"path":"","values":[{"name":"","value":{"type":"text","value":"Acme Viewer"}}]},
         {"path":"InprocServer32","values":[
            {"name":"","value":{"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\acmeview.dll"}}},
            {"name":"ThreadingModel","value":{"type":"text","value":"Apartment"}}]}]}
```

- `scope`: `machine` (`HKLM\SOFTWARE\Classes`, `Admin`, `owner = None`) | `user` (`HKCU\Software\Classes`, `User`,
  `owner` = SID nguồn). Không đọc/ghi `HKEY_CLASSES_ROOT`.
- `class`: `file_ext` (`.<đuôi>`) | `prog_id` | `clsid` (`CLSID\{GUID}`) | `type_lib` (`TypeLib\{GUID}`). Không có
  `AppID` (chứa `RunAs`, quyền kích hoạt) và `Interface`.
- `view`: chỉ có nghĩa với `clsid` (nhánh bị WOW64 chuyển hướng: `native` | `wow64_32`, ghi bằng cờ `KEY_WOW64_*`, không
  ghép `Wow6432Node` tay). Loại khác dùng chung giữa hai view → luôn `native`.
- Giá trị: `{"type":"text","value": "…"}` (ghi `REG_SZ`), `{"type":"dword","value": n}`, hoặc `{"type":"path","path":
  LogicalPath, "args": [token…], "index": n}` (applier dựng chuỗi: ngoặc kép, `,index`, đối số theo mục 2.1; ghi
  `REG_SZ`). Không có kiểu
  khác (không `REG_EXPAND_SZ`, nhị phân).

**Bảng cho phép** (khóa, tên giá trị, kiểu **bắt buộc**). Applier kiểm theo bảng, không theo nhãn payload tự khai: khóa,
tên hay kiểu không có trong bảng → `Failed` cả mục; collector gặp thì không thu cả mục.

| `class` | Khóa (tương đối gốc) | Giá trị → kiểu |
|---|---|---|
| `clsid` | gốc | mặc định → text; `AppID` không cho phép |
| | `InprocServer32` | mặc định → path; `ThreadingModel` → text ∈ {`Apartment`, `Free`, `Both`, `Neutral`} |
| | `LocalServer32` | mặc định → path |
| | `DefaultIcon` | mặc định → path (có `index`) |
| | `ProgID`, `VersionIndependentProgID` | mặc định → text dạng ProgID (`[A-Za-z0-9_.]`, ≤ 39 ký tự, không bắt đầu bằng số) |
| | `TypeLib` | mặc định → text dạng `{GUID}` |
| | `Version` | mặc định → text `số.số` |
| | `Programmable`, `Implemented Categories`, `Implemented Categories\{GUID}` | không giá trị |
| `prog_id` | gốc | mặc định → text; `FriendlyTypeName` → text |
| | `CLSID` | mặc định → text `{GUID}` |
| | `CurVer` | mặc định → text dạng ProgID |
| | `DefaultIcon` | mặc định → path |
| | `shell`, `shell\<động từ>` | mặc định → text (`<động từ>` `[A-Za-z0-9_]`, ≤ 32) |
| | `shell\<động từ>\command` | mặc định → path |
| `type_lib` | `<phiên bản>` | mặc định → text |
| | `<phiên bản>\<lcid>\win32`, `…\win64` | mặc định → path |
| | `<phiên bản>\FLAGS` | mặc định → text số; `<phiên bản>\HELPDIR` mặc định → path (thư mục) |
| `file_ext` | gốc | mặc định → text dạng ProgID; `Content Type` → text; `PerceivedType` → text ∈ {`text`, `image`, `audio`, `video`, `compressed`, `document`, `system`, `application`} |
| | `OpenWithProgids` | tên giá trị dạng ProgID → text rỗng |

Không có trong bảng (bị từ chối): `TreatAs`, `AutoConvertTo`, `InprocHandler32`, `Elevation`, `DelegateExecute`,
`DropTarget`, `ddeexec`, `ShellEx`, mọi `REG_EXPAND_SZ`.

- Mọi giá trị `path` theo bảng vai trò mục 2.2 (mã chạy, thư viện kiểu, tài nguyên, thư mục `HELPDIR`); `scope =
  machine` còn theo mục 2.2a.
- **Kiến trúc DLL** (`InprocServer32`, `TypeLib\…\win32|win64`): applier đọc header PE của **file thật trên máy đích** (không
  có trường kiến trúc trong payload), so với view: `wow64_32` / `win32` cần DLL x86; `native` / `win64` cần DLL x64 (máy
  x64) hoặc ARM64/ARM64EC/x64 (máy ARM64: client x64 giả lập dùng view native). Không khớp → `Skipped` kèm lý do.
- Collector chỉ thu gốc mà P5-1 chứng minh thuộc app: có giá trị `path` trỏ vào thư mục cài, hoặc là ProgID/CLSID/TypeLib
  được một gốc như thế tham chiếu. Không bao giờ thu `UserChoice`.
- Nguồn `scope = user` (P5-1b): user không đăng nhập đọc bản chép `UsrClass.dat` từ bản chụp (ADR 0018 mục 4). **Ngoại
  lệ đọc sống:** user đang đăng nhập đọc thẳng `HKEY_USERS\<SID>_Classes`, chỉ đọc, mở mọi cấp không theo liên kết
  registry, lệch thời điểm với bản chụp; vì bản chép từ bản chụp của hive đang nạp bị `RegLoadAppKeyW` từ chối (1009).
  Không đọc được đăng ký lớp của một user (kể cả gặp liên kết) → hạ các app cài theo user đó khỏi chép nguyên khối
  (fail-closed).

Applier, **gốc chưa có** (mọi `class`):
1. Gốc đã có ở phạm vi đang ghi hoặc phạm vi có hiệu lực hơn (`machine`: HKLM; `user`: HKCU **và** HKLM, để đăng ký user
   không che đăng ký máy) → so theo mục 2.3: giống → `Skipped`, khác → `Manual` (xung đột); trừ `file_ext` (dưới).
2. Bản ghi journal **sở hữu gốc** `{"owner_of": root, "marker": "TransferOS:<run_id>"}`.
3. `RegCreateKeyExW` gốc; `lpdwDisposition` = `REG_OPENED_EXISTING_KEY` (bên khác vừa tạo) → dừng, `Manual` (xung
   đột), không ghi gì. Vừa tạo → ghi ngay giá trị `TransferOSMarker` = marker (giá trị đầu tiên).
4. Mỗi khóa con (cha trước con) một bản ghi `{"key": path, "values": [tên, dữ liệu đã dựng]}` rồi tạo; khóa con mở ra
   đã có → `Failed`, dừng. Giá trị của gốc cũng có bản ghi như một khóa (`path` rỗng) trước khi ghi.

`undo` (thứ tự ngược bản ghi, lặp lại được):
- Bản ghi khóa/giá trị: gốc không còn, hoặc gốc không mang đúng marker → `Ok`. Ngược lại xóa từng giá trị còn và dữ liệu
  còn bằng; khóa con (không phải gốc) còn rỗng → xóa.
- Bản ghi sở hữu gốc (chạy sau cùng vì ghi đầu tiên): gốc mang đúng marker, **không còn khóa con, giá trị duy nhất là
  marker** → `RegDeleteKeyExW` (xóa khóa cùng marker trong một thao tác); còn thứ khác → giữ, `tracing::warn!`. Không bao
  giờ `RegDeleteTree`. Mất điện ở bất kỳ điểm nào: chạy lại cho cùng kết quả.

Applier, **`file_ext` gốc đã có**: chỉ **thêm** tên còn thiếu trong `OpenWithProgids` (ProgID đó phải đã có trên máy đích
hoặc được lần chạy này tạo `Done`); mỗi tên một bản ghi `{"added": [scope, view, root, tên, dữ liệu]}` trước khi ghi; không
đổi mặc định, không ghi marker vào gốc có sẵn. `undo`: giá trị còn và dữ liệu còn bằng → xóa; không đụng gì khác. Không
có gì để thêm → `Skipped`. `file_ext` gốc chưa có: giá trị mặc định (ProgID chính) chỉ đặt khi ProgID đó đã có hoặc vừa
tạo `Done`; không thì bỏ giá trị mặc định.
Chưa có khóa `OpenWithProgids` → bản ghi `{"added_key": [scope, view, root]}` trước khi tạo khóa; `undo` xóa khóa đó
(qua handle mở không theo liên kết) chỉ khi rỗng: không giá trị nào (kể cả giá trị mặc định) và không khóa con nào. Ngay
trước khi ghi một tên, applier kiểm lại tên đó trên chính handle ghi: đã có → bỏ tên đó, không ghi đè.

**Giới hạn đã biết (`OpenWithProgids` của đuôi có sẵn):**
- (a) Còn khe hở một lời gọi giữa lần kiểm lại (`read_raw` trên handle ghi) và `RegSetValueExW`: registry không có
  "ghi nếu chưa có".
- (b) Bản ghi `added` ghi trước lần kiểm lại. Nếu bên khác đã có đúng tên đó với dữ liệu rỗng `""`, bước áp bỏ qua tên
  đó nhưng hoàn tác vẫn có thể xóa nó.
- (c) Hoàn tác `added_key` xóa khóa `OpenWithProgids` rỗng kể cả khi khóa rỗng đó do bên khác tạo (sau bản ghi, trước
  khi Transfer OS tạo; hay giữa hai lần chạy hoàn tác).

Chấp nhận cả ba vì chỉ xóa một tên có dữ liệu rỗng hoặc một khóa rỗng, nên không mất dữ liệu; mọi xóa đi qua handle mở
không theo liên kết. Đóng hẳn phải đặt dấu sở hữu dưới gốc có sẵn, mà mục này không cho.

Thứ tự (lõi sắp): `type_lib` → `clsid` → `prog_id` → `file_ext`. `scope = user` hoàn tác ở nơi khác dùng hive của
`JournalEntry::user` (`common::UserRegistry`). Lõi (không phải applier) thêm `ManualTask` "Chọn ứng dụng mặc định cho
.<đuôi>" khi có mục `file_ext` `Done` (Windows chặn ghi `UserChoice`).

### 7. Lý do chặn chép nguyên khối (P5-5)

Dùng `AppBlock` của ADR 0013 (máy nguồn) và `Check` của planner (máy đích). Không có enum lý do riêng.

**Máy nguồn** (`AppRecord.blocks`, P4-5/P5-5 điền). Có mã nào dưới đây → app không được `CopyWhole`:

| Mã | Nguồn |
|---|---|
| `AppBlock::Driver` | ADR 0013; thêm: driver có ImagePath trong thư mục cài, hoặc file `.sys` trong thư mục cài |
| `AppBlock::System`, `Packaged`, `Antivirus`, `MachineLicense` | ADR 0013 |
| **`AppBlock::InstallDirUnmapped`** (mới) | `install_dir` không nằm dưới gốc `ProgramFiles`/`ProgramFilesX86`/`Profile(SID)` (ví dụ `D:\Apps\X`, `C:\X`, `ProgramData`). Không chặn `Reinstall` |
| **`AppBlock::ComponentsUnreadable`** (mới, P5-1a) | Collector tầng B lỗi khi đọc dịch vụ/tác vụ/lối tắt/đăng ký lớp trỏ vào thư mục cài (`TierBSource::components_in`): không biết đủ thành phần thực thi nên không chép nguyên khối; `notes` có `NOTE_COMPONENTS_UNREADABLE`. Không chặn `Reinstall` |

**Bắt buộc ở planner, không dựa GUI.** Planner máy đích kiểm lại khi `set_plan`/`start`: `AppChoice` `CopyWhole` cho app
có mã chặn ở trên → `CheckCode::PlanInvalid` (`Error`). Mục `Setting` của 4 loại mới, và mục `File`/`Directory` dưới
`install_dir`, gọi chung là **thành phần thực thi**, chỉ được áp khi app sở hữu nó có `strategy = CopyWhole` không bị chặn;
có trong `selected` mà app không như thế → `Skipped` ("ứng dụng không chép nguyên khối"). Mỗi thành phần thực thi thuộc
đúng một app (`validate`, mục 10). Thành phần khác (dữ liệu AppData/ProgramData, khóa cài đặt) theo `selected` như ADR 0011.
**Gắn thành phần `Setting` 4 loại vào app (P5-1, `tos-apps/src/tier_b.rs`).** Thành phần trỏ vào thư mục cài của
nhiều app thì thuộc app có thư mục cài **sâu nhất**, khi các thư mục đó lồng nhau. Nếu nó trỏ vào hai thư mục cài không lồng nhau,
nó không thuộc app nào (không vào manifest, nên không được tạo lại trên máy đích), và **mọi** app liên quan có ghi chú
`NOTE_SHARED_COMPONENT` ("có thành phần dùng chung với ứng dụng khác") trong `notes`.

**Quan hệ với quy tắc ghép mục của ADR 0013 (mục 2, 4).** Quy tắc "mục của app chỉ áp khi app `Installed*`/
`AlreadyInstalled`; app `Manual`/`Failed` thì mọi `components` thành `Skipped`" chỉ áp cho app `strategy = Reinstall`.
App `CopyWhole` theo bảng sau (ADR 0013 ghi chú tham chiếu tới đây):

| Trạng thái app `CopyWhole` | Thành phần thực thi | Thành phần dữ liệu |
|---|---|---|
| Không bị chặn, cổng mục 8 mở | áp | áp theo `selected` |
| Không bị chặn, cổng đóng | file đã chép giữ; 4 loại mới `Skipped` | áp theo `selected` |
| Không bị chặn, cổng mở nhưng có thành phần `Failed`/`Manual`/xung đột | áp; service/task không bật (mục 2.10) | áp theo `selected` |
| Bị chặn (nguồn hoặc đích) | `Skipped` | áp theo `selected` |

**Máy đích** (planner, làn C) cho mỗi app `CopyWhole`:

- **Không chạy được**: kiến trúc PE của `main_exe` (P5-1 ghi vào `AppRecord.arch`) không chạy được trên máy đích
  (ARM64 → x64; x86/x64 → ARM64 chạy được qua giả lập).
- **Đã có trên máy đích**: khóa Uninstall máy đích (HKLM, WOW6432Node, HKCU của user đích) khớp `DisplayName` +
  `Publisher` (không phân biệt hoa thường), hoặc cùng mã winget trong `winget list`, hoặc **thư mục cài đích đã tồn tại**, hoặc **service, task, gốc Classes có
  `path` cùng tên** với một thành phần của app đã có (mục 2.3).
  Cùng phiên bản cũng chặn; muốn thì chọn `Reinstall`. (Thư mục cài đích không tồn tại ⇒ không có trùng tên file trong đó,
  `KeepBoth` không đổi tên exe.)
  **Không dò `winget list`** (Lead-P5, PR C2): planner chạy trong agent, còn winget chỉ chạy trong phiên user (ADR 0013
  mục 4.7); app MSIX đã bị chặn ở máy nguồn (`Packaged`). Khóa Uninstall đọc HKLM, WOW6432Node và HKCU của user đích đã
  ánh xạ (hive chưa nạp: bản chép chỉ đọc); user đích chưa có hồ sơ thì không có HKCU (coi là "chưa có"); lỗi đọc, hay lỗi
  dò bất kỳ ở đây, chặn app với lý do "không kiểm tra được máy mới".
- **Runtime không cài được**: một mã trong `runtimes` (mục 9), có trong bảng tin cậy của chương trình, cài lỗi hoặc máy
  đích không chạy được winget (lúc chạy). Mã không có trong bảng không chặn (mục 9).

Thêm `CheckCode::CopyBlocked` (sau `Winget` của ADR 0013), `Warning`: "N ứng dụng không chép nguyên khối được", `detail`
liệt kê tên và lý do. Lúc chạy app bị chặn: `AppResult.outcome = Manual`, `message` = lý do; thành phần thực thi →
`Skipped`; thêm `ManualTask { app: Some(id) }` "Cài lại <tên app>".

### 8. Thu thập (P5-1) và thứ tự áp

- `tos-win` (W) cung cấp collector có bộ lọc theo danh sách thư mục cài (service, task, shortcut, classes) và hàm liệt kê
  driver trong thư mục cài. `tos-apps` (A, P5-1) gọi chúng trên đầu ra quét của P4-1 (`scan.rs`), gắn mục vào
  `components`, điền `main_exe`, `arch`, `runtimes`, `blocks`, `notes`. Thành phần không thuộc app tầng B nào không vào
  manifest. App `Reinstall` không mang 4 loại mới (trình cài tự tạo).
- Thứ tự trên máy đích (lõi, làn C), sau pha `Installing` của ADR 0013 (gồm runtime, mục 9). Mỗi app `CopyWhole` không
  bị chặn, lần lượt:
  1. đóng tiến trình của app trên máy đích theo ADR 0013 (nếu có);
  2. `Directory`/`File` của thư mục cài, rồi dữ liệu; `RegistryKey`;
  3. **cổng**: **mọi** mục `File` và `Directory` dưới `install_dir` (tính cả chính nó) trong manifest có kết quả `Done`,
     và số mục mỗi loại **bằng** `AppRecord.install_tree` (`files`, `dirs`; mục 9), con số máy nguồn ghi trên manifest đầy
     đủ trước khi thu hẹp (ADR 0011 `narrowed()` bỏ mục không chọn nên máy đích không tự biết mục nào bị bỏ). Thiếu hoặc
     lỗi → bỏ bước 4–6 của app (`Skipped`, "chưa chép đủ tệp chương trình"), `AppOutcome::CopiedPartly`. Máy nguồn cũng từ
     chối xuất (`PlanInvalid`) khi app `CopyWhole` mà người dùng bỏ chọn một `File`/`Directory` dưới `install_dir`;
  4. lõi điền `app_files`, `install_dir`; pha `Create`: `class_registration` (thứ tự mục 6) → `service` (topo, mục 2.10)
     → `scheduled_task` → `shortcut`;
  5. pha `Activate` (mục 2.10): service (topo) → task, chỉ khi điều kiện bật thỏa;
  6. kiểm sau chép (mục 9).
  Mỗi mục áp một lần dù thuộc nhiều app.
- `AppOutcome` (ADR 0013) thêm `Copied` và `CopiedPartly`. Tổng hợp theo thành phần thực thi của app:
  - `CopiedPartly` khi cổng bước 3 đóng, hoặc có thành phần thực thi `Failed` hoặc `Manual` (service tài khoản user, task
    `password`, ACL yếu, xung đột, chưa bật…; mỗi mục `Manual` đã có `ManualTask` riêng);
  - `Copied` khi mọi thành phần thực thi `Done` (service/task đã bật nếu nguồn bật), hoặc `Skipped` vì đã giống (mục 2.3)
    (`Skipped` vì kiến trúc DLL không khớp tính như `Manual`).
  Thành phần dữ liệu không ảnh hưởng `AppOutcome`. `AppState` (ADR 0013) thêm `Checking`.

### 9. Runtime (P5-4) và kiểm sau chép (P5-6)

**Runtime.** `AppRecord` thêm:

```rust
/// Mã winget của runtime app tầng B cần (VC++ redist, .NET Desktop Runtime, Java, WebView2). Tối đa 8, không trùng,
/// mỗi mã qua `is_winget_id`. Thiếu trong JSON = rỗng.
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub runtimes: Vec<String>,
/// Exe chính để chạy thử: `File` trong `components`, dưới `install_dir`. Thiếu = không chạy thử.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub main_exe: Option<LogicalPath>,
/// Số mục dưới `install_dir` (tính cả chính nó) trên manifest đầy đủ của máy nguồn (cổng mục 8).
/// `files == 0` (kể cả gói cũ thiếu trường) = app không `CopyWhole` được.
#[serde(default)]
pub install_tree: InstallTree,
```

`InstallTree { files: u32, dirs: u32 }` (`tos-model`, `Default` = 0, 0).

**Chọn `main_exe` (P5-1, `tos-apps/src/tier_b.rs`).** Máy nguồn chọn theo thứ tự, không chạy thử để đoán:
(1) `DisplayIcon` của khóa Uninstall: bỏ khoảng trắng hai đầu, bỏ hậu tố `,<số>` (có thể âm), bỏ cặp ngoặc kép bao
ngoài; không nhận chuỗi còn `"`, ký tự điều khiển, `%…%` chưa giải, UNC hay tiền tố `\\?\`, `\??\`, `\\.\`, hay không ở dạng
`X:\…`; chỉ nhận đuôi `.exe` (không phân biệt hoa thường); đường dẫn phải đổi được sang `LogicalPath` dưới `install_dir`
bằng guard W0 (so theo thành phần, không phân biệt hoa thường, chặn `~`) và có `File` tương ứng trong cây đã thu.
(2) Không có thì: đúng **một** `.exe` ở thẳng gốc `install_dir` (không đệ quy) sau khi loại tên chứa `unins`, `setup`,
`install`, `update`, `updater`, `crash`, `helper`, `report` (không phân biệt hoa thường; hằng `MAIN_EXE_EXCLUDED`).
(3) Còn lại (không có, hoặc từ hai exe trở lên) → `None`, ghi `notes` "không chạy thử". `arch` = kiến trúc PE của
`main_exe`; không có `main_exe` hoặc không đọc được PE → giữ kiến trúc theo quét.

`tos-apps/src/runtime.rs` dò trên máy nguồn (DLL/manifest trong thư mục cài, `*.runtimeconfig.json`, Java đi kèm) theo
bảng `rules/runtimes.json`, nhúng vào chương trình lúc biên dịch (`include_str!`), không đọc từ đĩa hay từ gói. **Máy đích
không tin danh sách trong gói**: chỉ cài mã có trong bảng nhúng của chính chương trình đang chạy
(`tos_apps::runtime::is_trusted(id)`); mã lạ → bỏ qua, ghi vào `AppResult.message` ("runtime không có trong danh sách tin
cậy"), không chặn app (chạy thử mục 9 sẽ báo nếu thiếu). Máy đích cài runtime ở pha `Installing` của ADR 0013 như app `scope = Machine` (cùng kiểm có
sẵn, journal hai bước `AppInstallStarted` → `AppInstalled`, thử lại, thời gian chờ), trước mọi app, mỗi mã một lần. Kết quả ghi vào
`AppResult.message` của app cần nó; lỗi → app bị chặn (mục 7).

**Chạy thử.** Trong **phiên user đích**, không bằng quyền admin của agent. User: app `scope = Some(InstallScope::User(sid))` → user đích
ánh xạ từ `sid`; app khác → user của phiên GUI đang nối với agent (SID lấy từ token đầu kia pipe, `access.rs`). User
đó không có phiên → không chạy. Chỉ chạy khi `main_exe` nằm trong `app_files` (đã chép xong) và cổng bước 3 mở.

`tos-ipc`:

```rust
pub enum UserOp {
    Apply {
        // ... item, data_file, stream_files hiện có ...
        /// Ngữ cảnh tầng B do agent dựng (mục 2.2); chỉ có với mục `shortcut`/`class_registration` của user.
        /// GUI đặt `ApplyContext.{package_id, run_id, app_files, install_dir}` đúng từ đây, không tự suy ra. Thiếu = rỗng (applier
        /// tầng B khi đó trả `Failed`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<AppApplyContext>,
    },
    // ... Collect, Undo, Winget (ADR 0013) ...
    /// Máy đích, sau khi áp xong app chép nguyên khối: chạy thử exe chính (ADR 0014 mục 9).
    LaunchCheck { app: AppId, exe: String, timeout_secs: u32 },
}
pub enum UserTaskOutcome {
    // ... biến thể hiện có và của ADR 0013 ...
    Launched(LaunchOutcome),
}
```

GUI gọi `tos_win::launch::launch_check(exe, timeout)` (làn W; GUI không có `unsafe`). Hàm kiểm lại: tuyệt đối, cục bộ,
`.exe`, không reparse point. Rồi: tạo Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), `CreateProcessW` với
`lpApplicationName` = exe, không đối số, `bInheritHandles = FALSE`, `CREATE_SUSPENDED`, thư mục làm việc = thư mục của exe;
`AssignProcessToJobObject` thành công mới `ResumeThread` (lỗi → `TerminateProcess`, `StartFailed`). Chờ `timeout_secs`
(`LAUNCH_TIMEOUT_SECS = 15`, trần 120). Hết giờ còn chạy → `WM_CLOSE` các cửa sổ cấp cao của tiến trình trong Job, chờ 5
giây, `TerminateJobObject`. Job không phải sandbox: chạy thử có thể ghi cấu hình như lần mở app đầu tiên của người dùng,
không có journal; ADR chấp nhận vì đó là việc người dùng sẽ làm, và người dùng tắt được (dưới).

`AppApplyContext { package_id: String, run_id: String, app_files: Vec<String>, install_dir: String }` (`tos-ipc`; mục
user luôn pha `Create`).

**Khớp gói là trách nhiệm của agent** (lead chính, PR C):
1. Agent dựng `package_id`, `run_id` của `AppApplyContext` từ **job đang áp**, không bao giờ lấy từ dữ liệu client gửi lên.
2. GUI chỉ nhận `UserOp` từ pipe đã xác minh đầu kia là agent (kiểm danh tính pipe hiện có, ADR 0003, 0007). Đó là cơ
   sở để GUI tin `package_id`; GUI không tự đối chiếu với gói nào.
3. GUI chỉ kiểm dạng:
   - `run_id` đúng 32 ký tự hex thường;
   - `package_id` theo quy tắc mã gói: 1–64 ký tự `[A-Za-z0-9_-]`, như `tos_package`.

   Sai dạng → mục `Failed`, không gọi applier.

**`roots` của mục user áp trong phiên GUI** (lead chính, PR C; không đổi IPC). GUI tự dựng `ApplyContext.roots` trong
phiên user đích:
- Gốc lấy từ known folder của máy đích bằng `SHGetKnownFolderPath`, dùng lại hàm của `tos-win`. Không đọc biến môi
  trường, không lấy gì từ gói.
- `PathRoot::Profile(owner)` chỉ ánh xạ vào hồ sơ của user phiên khi `owner` đúng là SID nguồn mà `sid_map` đã ghép với
  user đó.
  - `owner` khác, hay `Profile` của người khác → không ánh xạ → `resolve` lỗi → mục `Failed`/`Manual`.
  - Không bao giờ ánh xạ sang hồ sơ khác.
- Gốc không tra được → không có mặc định (fail-closed).
- `roots` này chỉ dùng cho mục `RunContext::User`, không nâng quyền. Mục của máy (`common_*`, `scope = machine`, service,
  task) chỉ agent áp.
- Test: `owner` khớp; `owner` không khớp; gốc không tra được.

`tos-model` (`plan.rs`):

```rust
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LaunchOutcome {
    /// Còn chạy khi hết giờ: coi là mở được.
    Running,
    /// Tự thoát trước hạn. Mã 0 coi là đạt (app một bản chuyển cho bản đang chạy).
    Exited { code: u32 },
    /// Không tạo được tiến trình: mã lỗi Win32 (2 không thấy file, 193 sai định dạng, 740 cần nâng quyền...).
    StartFailed { win32: u32 },
}
pub const LAUNCH_TIMEOUT_SECS: u32 = 15;
```

`AppResult` (ADR 0013) thêm `#[serde(default, skip_serializing_if = "Option::is_none")] pub launch: Option<LaunchOutcome>`
(`None` = không chạy thử). `AppChoice` thêm `#[serde(default = "yes")] pub launch_check: bool` (mặc định bật cho app
`CopyWhole` có `main_exe`).

Đạt = `Running` hoặc `Exited { code: 0 }`. Không đạt → app giữ nguyên (không tự hoàn tác), `ManualTask` "Kiểm tra <tên
app>" kèm gợi ý theo mã: `0xC0000135`/`0xC000007B` → thiếu runtime/DLL; 740 → app cần quyền admin (không phải lỗi chép).
`AppResult.outcome` không đổi vì kết quả chạy thử.

### 10. Phiên bản và kiểm gói

- **Dùng `SCHEMA_VERSION = 3` do ADR 0013 đặt** (PR M của 0013 tăng 2 → 3, đọc `1..=3`); PR M của ADR 0014 không tăng
  thêm. Manifest `schema_version < 3` không được chứa 4 `SettingKind` mới
  hay trường mới của mục 9 (kiểm gói báo lỗi); `install_tree` thiếu = 0 nên app `CopyWhole` của gói cũ tự bị chặn (mục
  9). Bản cũ gặp gói 3 thì từ chối rõ ràng theo số phiên bản, không lỗi giải mã giữa chừng. `PROTOCOL_VERSION` giữ 1
  (giao thức mạng VERSION 3 đã chặn khác bản). ADR 0016 (Lead-P6), nếu đổi manifest, tăng tiếp lên 4.
- Biến thể thêm vào enum của ADR 0013: `AppBlock::{InstallDirUnmapped, ComponentsUnreadable}`, `AppOutcome::{Copied, CopiedPartly}`,
  `AppState::Checking`, `CheckCode::CopyBlocked`.
- Kiểm gói (cùng chỗ ADR 0013 kiểm `AppRecord`): `main_exe` hợp lệ và là `File` trong `components` dưới `install_dir`;
  `install_tree.files`/`dirs` không nhỏ hơn số `File`/`Directory` dưới `install_dir` còn trong manifest; app `CopyWhole`
  không có mục `File`/`Directory` có đích là tổ tiên của `install_dir` hay chính gốc (mục 2.2a);
  `runtimes` đúng ràng buộc; app có mã chặn mà `strategy = CopyWhole` → lỗi; mục `Setting` của 4 loại mới và `File` dưới
  `install_dir` của app `CopyWhole` thuộc đúng một app. Payload 4 loại không kiểm ở đây (applier tự kiểm).
- Tạo lại `docs/schema/`; `types.ts` GUI sinh lại.
- Từ bản phát hành đầu tiên, mọi biến thể enum mới trong manifest phải tăng `SCHEMA_VERSION` (lead chính, khi duyệt
  #151).

### 11. Applier `RegistryKey`

Dùng applier của ADR 0013 (P4-3, làn W, `tos-win/src/regkey.rs`: sao lưu `RegSaveKeyEx`, hoàn tác `RegRestoreKey`). Nó từ
chối khóa nguy hiểm (`HKLM\SYSTEM`, `SAM`, `SECURITY`, `…\CurrentVersion\Run*`, `Policies`, `Classes\CLSID`,
`Image File Execution Options`), nên service (`Services\<tên>`) và đăng ký COM/đuôi file của tầng B chỉ đi bằng
`SettingKind` `service`/`class_registration` của ADR này. Collector P5-1 không đưa khóa dưới `Software\Classes` vào
mục `RegistryKey`.

**Yêu cầu với applier đó** (điều kiện để ADR này đứng được; Lead-P4 ghi vào ADR 0013 trước khi duyệt 0014): từ chối
**toàn bộ** `Software\Classes` (HKLM, HKCU, cả hai view, `HKEY_USERS\<SID>_Classes`) và `Services` dưới mọi
`ControlSet`, kể cả gói tự dựng; collector nào cũng không đủ thay kiểm ở applier vì manifest không tin cậy.

## Chia việc cài đặt

| PR | Làn | Nội dung | Phụ thuộc |
|---|---|---|---|
| M | M | 4 `SettingKind`; `ApplyContext.{package_id, run_id, app_files, install_dir, phase}` + `ApplyPhase`; `AppRecord.{main_exe, runtimes, install_tree}` + `InstallTree`; `AppChoice.launch_check`; biến thể enum ADR 0013 (mục 10); `UserOp::Apply.app` + `AppApplyContext` (thêm `install_dir`); `LaunchOutcome`, `LAUNCH_TIMEOUT_SECS`, `AppResult.launch`; `UserOp::LaunchCheck`, `UserTaskOutcome::Launched`; kiểm gói theo `SCHEMA_VERSION = 3` (số do PR M của 0013 đặt); `ModelError::UndoBlocked` (mục 2.4); schema. Ngoài làn, tối thiểu để workspace biên dịch (ghi rõ trong PR): nhánh `SettingKind` ở `tos-cli/src/settings.rs::what`, nhánh `UserOp::LaunchCheck` trả `Failed { "chưa hỗ trợ" }` ở `apps/gui/src-tauri/src/agent.rs::user_task`, `SettingKind` trong `apps/gui/src/ipc/types.ts` | PR cài ADR 0013 gộp; C-4 gộp |
| W0 | W | `settings/guard.rs`: kiểm ACL mục 2.2a (cây + tổ tiên), kiểm SDDL trước khi ghi, `runs_elevated` (mục 2.9), kiểm đường dẫn theo vai trò + PE + danh sách trình thông dịch + token đối số (mục 2.1, 2.2) | PR M |
| W1 | W | `settings/service.rs` (P5-2), `settings/task.rs` (P5-3): lớp API kiểu nội bộ trước; nối `SettingKind` + `Applier` (hai pha, xung đột, `UndoBlocked`) chỉ sau W0 | — / PR M, W0 |
| W2 | W | `settings/shortcut.rs`, `settings/classes.rs`, `launch.rs` (P5-1, P5-6) | PR M, W0; rebase tuần tự trên W1 (`settings/mod.rs`, `Cargo.toml`) |
| A | A | P5-1 gắn thành phần, `install_tree`; P5-4 `runtime.rs` + `rules/runtimes.json` nhúng, `is_trusted` | ADR 0013 P4-1, P4-3; #70 (tách module) gộp |
| C | C | planner: nguồn gốc gói (mục 2.9), kiểm SDDL trước khi ghi và không đặt ACL lên gốc dùng chung (2.2a), chặn (mục 7), cổng `install_tree`, hai pha và đồ thị phụ thuộc (2.10, 8), hoàn tác giữ đường dẫn `UndoBlocked.keep` (2.4), `app_files`, `run_id`, runtime chỉ theo bảng tin cậy (9), `LaunchCheck` qua `UserTask`, `ManualTask` đuôi file; `setting_appliers()` thêm 4 applier | PR M, W0, W1, W2, C-4; P4-5, P4-6 |
| U | U | tên nhóm 4 loại, hiện lý do chặn/xung đột/chưa bật, `AppResult.launch` ở màn Hoàn tất, công tắc `launch_check`, `UserOp::LaunchCheck` gọi `launch_check` | PR M, W2 |

**Mỗi điểm gộp đều biên dịch và mặc định từ chối.** Thứ tự: PR cài ADR 0013 → M → W0 → W1, W2 → A, C, U. Từ PR M tới
PR C, lõi coi mọi mục của 4 loại mới là `Manual` ("chưa hỗ trợ"): `setting_appliers()` chưa đăng ký applier nào cho chúng,
và mục `Setting` không có applier phải ra `Manual`, không `Done`/`Skipped` (PR M thêm test cho điều này nếu lõi đang làm
khác). Applier W1/W2 chỉ được đăng ký trong PR C, sau khi W0 đã gộp; không PR nào đăng ký applier chạy quyền cao mà thiếu
kiểm ở W0.

Test tự động bắt buộc (không chờ VM): bản giả SCM/Task Scheduler/registry trong bộ nhớ cho từng applier: journal lỗi →
không tạo gì; mất điện sau từng bước (journal có, đối tượng chưa/đã có, dấu chưa ghi) → `undo` đúng; đối tượng bị tạo lại
bởi bên khác giữa kiểm và tạo; đối tượng người dùng tạo lại sau → hoàn tác không đụng; XML task có principal/action khác
payload → `Failed`; exe ngoài `app_files` → `Failed`; khóa Classes ngoài danh sách cho phép → `Failed`; thành phần thực thi
của app bị chặn → `Skipped`; `Debug` không lộ bí mật giả; khóa Classes vị trí server mang `text` thay `path` → `Failed`;
`RegCreateKeyExW` trả `REG_OPENED_EXISTING_KEY` → không ghi gì; mất điện trước/sau khi xóa marker; thêm
`OpenWithProgids` vào đuôi có sẵn rồi hoàn tác; exe chạy quyền cao trong thư mục cho `Users` sửa → `Manual`; task đăng
ký tắt rồi bật, hoàn tác khi còn instance → `UndoBlocked`; service tạo ở `disabled`, chỉ đổi start type ở pha `Activate`; mất điện
giữa `CreateServiceW` và ghi dấu → `UndoBlocked` loại "không chứng minh được sở hữu", người dùng xóa service rồi chạy lại
thì xong; lỗi API bất kỳ trong `undo` (mở, truy vấn, dừng, xóa) → `UndoBlocked`, không phải `Err` thường; service còn
chạy sau `DeleteService` (đánh dấu xóa) → `UndoBlocked`; service/task không mang dấu mà trỏ vào thư mục cài →
`UndoBlocked`, lõi bỏ qua đúng bốn hành động file cũ hơn dưới `install_dir` nhưng vẫn gọi `undo` của mọi bản ghi khác
(dữ liệu, registry, cài đặt, service B mà service A kẹt phụ thuộc vào), báo chưa xong kèm cách gỡ kẹt; `undo_step` giữ
được biến thể `UndoBlocked` trước khi đổi thành chuỗi; một thành phần `Failed` → không bật
service/task nào của app; chu trình phụ thuộc → `Failed`, phụ thuộc bị bỏ chọn → `Manual`; service/task cùng tên có sẵn
→ luôn `Manual` (xung đột) và chặn thứ phụ thuộc, gốc Classes không có `path` trùng hết → `Skipped` tính đạt; exe quyền cao là `cmd.exe`/`python.exe` đi kèm → `Manual`; token
`path` ngoài `install_dir`, token `text` trông như đường dẫn, `working_dir` ngoài `install_dir` ở phần quyền cao → `Manual`;
dựng dòng lệnh: token rỗng, có dấu cách kết thúc bằng `\`, `"` sau nhiều `\` (tách lại ra đúng token); DLL không phải PE
ở vị trí mã chạy → `Failed`, `.tlb` không PE được nhận; SDDL trong manifest cho `Users` sửa → phần quyền cao `Manual`
trước khi chép; mục `Directory` là tổ tiên của `install_dir` → kiểm gói từ chối; mã runtime ngoài bảng nhúng → không
cài; manifest `schema_version = 2` có loại mới → từ chối, gói 2 có app `CopyWhole` → bị chặn; thiếu một `Directory` dưới
`install_dir` → cổng đóng; trước PR C mục 4 loại mới → `Manual`; bỏ chọn một DLL ở máy nguồn → xuất bị từ chối, và gói thu hẹp thiếu
file → cổng đóng; DLL x86 dưới `wow64_32` trên máy x64 được nhận; gói không mã hóa từ ổ rời → service, task
`system`/`highest`, COM `machine` thành `Manual`, shortcut và dữ liệu vẫn áp, còn gói mạng/gói mã hóa đã `unlock` thì tạo; app có dữ liệu được chọn nhưng bị chặn → dữ liệu vẫn áp.

## Thử trên máy thật (gom lượt VM)

Tạo/dừng/xóa service thật; nhập task thật với user khác SID, `s4u`, tài khoản máy; shortcut trên Desktop chuyển hướng
OneDrive; đăng ký COM 32/64 bit; chạy thử exe thật trong phiên user; 5 app không có trên winget (P5-7). Test thật đánh dấu
`#[ignore = "chỉ chạy trên VM: …"]`, ghi "chờ thử máy thật".

## Hệ quả

- Không đổi `ItemKind`, định dạng `tos-package` (index, luồng) và `JournalAction`. Dùng `SCHEMA_VERSION = 3` do ADR 0013 đặt (mục 10).
- Lõi đổi hai hành vi chung: hoàn tác bỏ qua bản ghi file dưới đường dẫn `UndoBlocked.keep` (thêm biến thể `ModelError`,
  PR M); `Directory` đã có không bị đổi bảo mật.
- Applier tầng B phụ thuộc lõi điền `app_files`; gọi ngoài lõi (test) phải tự điền.
- Không làm: driver, service trong `svchost` của Windows, task `password`/`group`/`ComHandler`, `AppID`, ghim taskbar/Start,
  `UserChoice`, `FailureActions`/SDDL/trigger của service. Đều thành việc làm tay hoặc ghi trong `message`/`notes`.

## Phản biện

Codex (`codex exec -s read-only`, 2026-12-10) nêu 25 điểm trên bản nháp đầu; đã sửa: kiểm "thuộc app" bằng `app_files`
và gốc `ProgramFiles` (1), đối chiếu XML với metadata và chỉ nhận `Exec` (2), danh sách khóa Classes cho phép, xét che
HKLM, bỏ `AppID` (3), bỏ `RegDeleteTree`, hoàn tác theo giá trị đã ghi (4), dấu `run_id` cho service/task (5, 6), mỗi bước
tạo thư mục một bản ghi trước và file tạm mang `run_id` (7), cổng "đủ tệp chương trình" và thư mục cài đích phải chưa có
(8), planner bắt buộc kiểm chặn (9), phân biệt thành phần thực thi với dữ liệu theo ADR 0011 (10), đường dẫn là
`LogicalPath` (11, 12), chọn user chạy thử (13), Job tạo suspended rồi gắn (14), bảng principal ↔ tài khoản khi đăng ký
(15), `password` thành `Manual` (16), `TASK_IGNORE_REGISTRATION_TRIGGERS` (17), ánh xạ `UserId` của trigger, bỏ `group`
(18), duyệt đệ quy và tạo thư mục task (19), máy trạng thái hoàn tác service (20), `view` chỉ cho CLSID (21), điều kiện
ProgID cho đuôi file (22), kiến trúc theo PE của exe/DLL (23), đo payload hoàn chỉnh và `Debug` tay (24), hợp đồng điểm
ghép: collector theo ngữ cảnh, `package_id`/`run_id`, `ManualTask` do lõi thêm, nhánh tối thiểu cho GUI/CLI trong PR M,
`launch.rs` ở làn W (25).

Lượt 2 (cùng ngày) nêu 12 điểm, đã sửa: bảng khóa + tên giá trị + kiểu bắt buộc cho Classes, vị trí server chỉ nhận
`path` (1); kiểm DACL exe và thư mục cha cho phần chạy quyền cao, mục 2.2a (2); `REG_OPENED_EXISTING_KEY` dừng nhánh tạo
mới (3); bản ghi sở hữu gốc ghi đầu, hoàn tác sau cùng, xóa gốc và marker trong một thao tác (4); hoàn tác riêng cho giá
trị thêm vào đuôi có sẵn, không marker (5); task đăng ký tắt rồi bật, hoàn tác tắt + dừng instance (6);
`install_file_count` cho cổng sau thu hẹp, máy nguồn từ chối bỏ chọn file chương trình (7); `UserOp::Apply.app` chuyển
ngữ cảnh tầng B cho GUI (8); kiến trúc DLL đọc từ PE thật, so theo view (9); bảng quan hệ với quy tắc ghép mục của ADR
0013 (10); tổng hợp `Manual` vào `CopiedPartly` (11); yêu cầu applier `RegistryKey` từ chối toàn bộ `Software\Classes`
và `Services`, ghi trong ADR 0013 (12).

Lượt 3 nêu 3 điểm chặn, cùng về kiểm ACL (mục 2.2a), đã sửa: từ chối DACL null và chủ sở hữu ngoài tập tin cậy (1); task
user `highest` tính là phần chạy quyền cao (2); kiểm cả cây chương trình gồm DLL phụ thuộc, không chỉ exe đăng ký (3).
Codex xác nhận các cách sửa còn lại của lượt 2 không còn điểm chặn.
Lượt 4 (chỉ mục 2.2a) nêu 2 điểm, đã sửa: duyệt thật cả cây dưới thư mục cài thay vì chỉ `app_files` (1); tổ tiên chỉ xét
quyền thay/đổi tên thành phần đường dẫn, không xét trên gốc ổ (2).
Lượt 5 (chỉ mục 2.2a): không còn điểm chặn.

Lead chính (2026-12-10) duyệt thiết kế kèm 2 điều kiện: (1) có hiệu lực sau khi ADR 0013 duyệt với hai điều kiện ở mục 7, 11
và tên enum khớp; (2) thêm mục 2.9 nguồn gốc gói (đã thêm).

Agent PM dự án (2026-12-10) nêu 11 điểm trên bản đã duyệt thiết kế, đã sửa (đổi thiết kế mục 2–10, đã báo lead chính):
service tạo ở `disabled`, bật ở pha sau, hoàn tác nhận ca mất điện qua `image_path` (1, mục 3); thứ không mang dấu mà trỏ vào thư mục cài → `UndoBlocked` giữ thư mục cài, lõi vẫn hoàn tác phần khác (2, mục 2.4); đối số là token có kiểu, cấm trình thông
dịch, `working_dir` và `Parameters` trong thư mục cài cho phần quyền cao (3, mục 2.1, 2.2a); không đặt ACL nguồn lên gốc
dùng chung, kiểm SDDL trước khi ghi (4, mục 2.2a); hai pha tạo/bật và đồ thị phụ thuộc (5, mục 2.10); "đã giống" khác
"xung đột" (6, mục 2.3); runtime chỉ theo bảng nhúng tin cậy (7, mục 9); đường dẫn theo vai trò, phạm vi là `install_dir`
của app (8, mục 2.2); `SCHEMA_VERSION` 3 (9, mục 10); cổng đếm cả `File` lẫn `Directory` (10, mục 8); thứ tự PR có W0 kiểm
an toàn trước, mỗi điểm gộp mặc định từ chối (11).

Lead chính (2026-12-10) duyệt lại bản sửa kèm điều kiện: hoàn tác không dừng toàn bộ mà chỉ giữ đường dẫn đang dùng
(`UndoBlocked.keep`, mục 2.4); ghi danh sách trình thông dịch là danh sách chặn tối thiểu (2.2a).

Codex lượt 6 (sau bản sửa 11 điểm và điều kiện của lead chính) nêu 8 điểm, 5 chặn, đã sửa: mọi nhánh `undo` không chứng
minh được đối tượng đã đi, kể cả lỗi API và service đánh dấu xóa còn chạy, trả `UndoBlocked` (1, mục 2.4, 3, 4); bỏ suy sở
hữu từ dòng lệnh + `disabled` cho ca mất điện, thành "không chứng minh được sở hữu" (2, mục 3); `reason` nói nguyên nhân và
cách gỡ kẹt, xóa bằng tay rồi chạy lại thì xong (3, mục 2.4); service/task/gốc Classes có `path` cùng tên có sẵn luôn là
xung đột, "đã giống" chỉ cho thứ không tham chiếu thư mục cài, không qua `Activate` (4, 6, mục 2.3); `keep` chỉ chặn
`FileCreated`/`FileReplaced`/`DirCreated`/`DirMetadataChanged`, mọi `undo` khác vẫn chạy (5, mục 2.4); thuật toán dựng
dòng lệnh đầy đủ (7, mục 2.1); lõi khớp `UndoBlocked` trước khi đổi lỗi thành chuỗi, không cần đọc `undo` của `Setting` (8).
Lượt 7 (kiểm cách sửa lượt 6) nêu 1 điểm chặn và 2 điểm nên sửa, đã sửa: kiểm trùng tên service/task/gốc Classes trước khi
chép và chặn app, ca chạy đua còn lại có bản ghi bảo vệ chỉ đọc trả `UndoBlocked` (1, mục 2.3, 7); mở lại sau
`DeleteService` tách ba kết quả, đánh dấu xóa → `UndoBlocked` (2, mục 3); thêm loại `reason` "lỗi khi kiểm/gỡ" (3, mục 2.4).
Lượt 8: không còn điểm chặn; hai điểm nên sửa (bản ghi bảo vệ là ngoại lệ của "không ghi journal", tách lỗi khi kiểm của
bản ghi bảo vệ sang loại "lỗi khi kiểm/gỡ") đã sửa.

Lead chính (2026-12-10) duyệt bản sau Codex lượt 6–8, kèm điều kiện đã ghi vào mục 2.4: phép "trỏ vào thư mục cài" so sau
chuẩn hóa như `guard.rs`, không chuẩn hóa được thì coi như có trỏ vào.
