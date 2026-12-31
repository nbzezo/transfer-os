# ADR 0016 — Chuyển tăng dần: gửi trước gói nền, hôm bàn giao chỉ gửi phần đổi (P6-1)

Trạng thái: đã duyệt · 2026-12-10 · lead chính (mạng chỉ dùng gói nền mã hóa; `state.json` theo DACL journal; log Fetch) · Lead-P6 · làn M (+ cài đặt ở làn T, C, U) · mã: `crates/tos-model/src/manifest.rs`,
`crates/tos-package/src/{lib,write,read}.rs`, `crates/tos-transport/src/{lib,file,cloud}.rs`, `net/{mod,proto}.rs`,
`crates/tos-ipc/src/lib.rs`, `crates/tos-core/src/source.rs`, `crates/tos-cli`, `crates/tos-agent`, `apps/gui`, `docs/schema/`

## Bối cảnh

KE-HOACH P6-1: "đồng bộ trước khi bàn giao, hôm bàn giao chỉ gửi phần đổi (theo băm/thời gian sửa)". Người dùng còn
dùng máy cũ tới ngày bàn giao; gửi lại cả gói hôm đó tốn thời gian nhất khi đường truyền chậm (Wi-Fi, thư mục đám
mây P6-3 mất hàng giờ tới hàng ngày cho vài trăm GB).

Hiện trạng mã (main e5aea14, sau ADR 0013, 0014):

- **`ItemId` không ổn định giữa hai lần quét**: là số thứ tự trong manifest (`source.rs` gán theo thứ tự duyệt), thêm
  hay bớt một file làm dịch mọi id phía sau. Khóa ổn định có sẵn: `LogicalPath` (gốc + `rel` không phân biệt hoa
  thường), `validate` đã dùng nó để chặn trùng đường dẫn.
- **Khối theo vị trí, không theo nội dung** (ADR 0004, 0006): mọi luồng nối theo thứ tự mục rồi cắt 64 MiB; một file
  đổi cỡ làm lệch mọi khối phía sau. `has()` của sink gắn với một `package_id`, gói mã hóa suy khóa theo `package_id`
  (ADR 0015): không dùng lại được khối giữa hai gói bằng cơ chế tiếp tục khi đứt.
- **Máy đích chỉ có một lần áp đang mở**: một `journal.jsonl`, marker `journal\package.txt`; gói khác mã bị chặn
  "còn một lần chuyển chưa xong". IPC không có `accept`, agent không bao giờ `finish()` journal. Applier thấy bản mới
  của chính file nó đã chép là **trùng tên** (mặc định KeepBoth → "a (máy cũ).txt"). Hoàn tác `FileCreated` xóa thẳng,
  không kiểm file đã bị lớp sau đổi. Máy đích không lưu manifest của lần đã áp.
- `FileItem.blake3` có trong mô hình nhưng chưa ai điền; quét không đọc nội dung, chỉ `walk` trên bản chụp VSS (cỡ,
  ngày sửa, thuộc tính, SDDL, tên và cỡ ADS).
- `RegistryKey` và payload của `Setting` nằm trong manifest; dữ liệu trong khối chỉ có luồng chính và ADS của `File`,
  và `streams` của `Setting`.
- `SCHEMA_VERSION` = 3 (ADR 0013, dùng chung với 0014); ADR 0013 mục 8 và 0014 ghi "0016 lên 4 nếu đổi manifest".

## Quyết định

### 1. Mô hình: gói nền gửi trước, gói tăng dần đầy đủ về nội dung nhưng mượn khối của gói nền, áp **một lần**

- **Gói nền** là gói thường (ADR 0001) ghi/gửi trước ngày bàn giao. Máy đích **nhận và giữ, không áp**.
- Hôm bàn giao, máy nguồn quét lại như thường và ghi **gói tăng dần**: manifest **đầy đủ** của lần quét mới (mọi mục
  đang chọn, `ItemId` mới), nhưng luồng chính của file **không đổi** so với gói nền không được đọc lại: index trỏ
  vào khối của gói nền. Chỉ file đổi/mới, ADS và luồng của cài đặt đi trong khối của gói tăng dần.
- Máy đích áp **gói tăng dần** như một gói thường: một journal, một lần áp, hoàn tác như hôm nay. Bên đọc lấy dữ liệu
  mượn từ thư mục gói nền.
- Hệ quả trực tiếp: file bị xóa ở nguồn sau ngày gửi trước không có trong manifest mới nên không được áp; không cần
  danh sách xóa, không cần journal nhiều lớp, không đổi applier, planner, chính sách trùng, hoàn tác.
- **Một tầng**: gói nền phải là gói không tăng dần. Gửi tăng dần nhiều lần (ví dụ hằng ngày) thì mỗi lần so với cùng
  gói nền; gói tăng dần mới thay gói tăng dần cũ (mã gói mới).

### 2. Manifest bản 4

`SCHEMA_VERSION` 3 → 4; bên đọc nhận `1..=4`, bên ghi chỉ ghi 4. Thêm vào `Manifest` (serde default, bỏ khi rỗng):

```rust
/// Gói này mượn khối của gói nền (ADR 0016). `None` = gói thường.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub base: Option<BaseRef>,
/// Gửi trước ngày bàn giao: máy đích nhận và giữ, không đề xuất áp (ADR 0016 mục 5).
#[serde(default, skip_serializing_if = "std::ops::Not::not")]
pub presync: bool,

pub struct BaseRef {
    /// Mã gói nền (cùng dạng `package_id`).
    pub package_id: String,
    /// blake3 hex của byte `index.json` của gói nền **đúng như lưu** (gói mã hóa: index vẫn rõ, ADR 0015 mục 5).
    pub index_blake3: String,
    /// blake3 hex của byte `manifest.json` của gói nền đúng như lưu (gói mã hóa: bản mã).
    pub manifest_blake3: String,
}
```

- `validate`: bản < 4 có `base`/`presync` khác mặc định → lỗi; `base.package_id` hợp lệ và **khác** mã gói này khi
  so **không phân biệt hoa thường** (`file::package_dir` đưa mã về chữ thường: hai mã chỉ khác hoa thường dùng chung
  thư mục); băm là 64 ký tự hex thường; `base` và `presync` không cùng bật (gói gửi trước không tự là gói tăng dần).
- `base` nằm trong bản rõ của manifest. Gói mã hóa: được bảo vệ bởi thẻ xác thực của bản mã manifest; **AAD của ADR
  0015 mục 3 giữ nguyên** (header ‖ tên ‖ blake3(index)), định dạng blob mã hóa không đổi. Gói rõ: không chống sửa có
  chủ đích (như mọi gói rõ), chỉ chống lẫn gói nền. Đổi gói nền là bị phát hiện ở mục 4.
- Giữ nguyên các kiểm của 0013/0014: lời gọi `manifest.check_apps()` sau `index_limits(index)` trong `validate`.

### 3. Index: đoạn mượn khối của gói nền

`Segment` thêm `#[serde(default, skip_serializing_if = "Not::not")] pub base: bool`. `base = true`: `chunk`,
`offset`, `len` chỉ **khối của gói nền** (theo index gói nền); `item`, `stream`, `file_offset` vẫn theo manifest
gói tăng dần.

- Chỉ luồng chính (`stream = None`) của `File` được mượn. ADS và luồng `Setting` luôn gửi lại (nhỏ; ghi ADS không
  chắc đổi ngày sửa của file).
- **Kiểm hai bước** (vì gói mã hóa kiểm index trước khi giải mã manifest, ADR 0015 mục 5):
  1. *Cấu trúc cục bộ*, trước KDF/giải mã, trong `crypt::validate_index` và `index_limits`: đoạn `base = false` như
     hôm nay (khối phải có trong `index.chunks`); đoạn `base = true` chỉ kiểm dạng (`stream = None`, `len > 0`,
     không tràn số), **không** đòi khối có trong index của chính gói.
  2. *Tham chiếu nền*, sau khi manifest đã đọc (gói mã hóa: đã xác thực): `validate` thêm tham số
     `base: Option<&PackageIndex>`. Có đoạn `base = true` mà manifest không có `base` hoặc bên gọi không đưa index nền →
     lỗi; khối phải có trong index nền và `offset + len ≤ raw_size` của khối đó. `unlock`, `open_encrypted_parts`,
     `check_complete` có bản nhận gói nền và đi đủ hai bước.
- **Phủ đủ, bản ≥ 4**: hôm nay `validate` chỉ kiểm phủ liền cho luồng **có** đoạn (index không đoạn nào vẫn qua). Từ bản
  4, gói hoàn tất phải phủ liền từ 0 tới đúng cỡ **mọi luồng cỡ > 0** trong manifest (luồng chính, ADS, luồng
  `Setting`), tính cả đoạn mượn. Làn M xem writer hiện xử lý file đọc lỗi lúc đóng gói thế nào: mục không có dữ liệu
  phải bị bỏ khỏi manifest hoặc mang dấu rõ, không được thiếu đoạn ngầm. Bản 1–3 giữ mức kiểm cũ.
- `chunks` của index gói tăng dần chỉ liệt kê khối của chính nó. Gói tăng dần không có khối nào (không file nào đổi)
  vẫn hợp lệ.

### 4. Ghi và đọc (`tos-package`, làn M)

**Gói nền đã kiểm** — `BaseInput::open(source)` / `BaseInput::open_encrypted(source, &Password)`: đọc
`index.json` và `manifest.json` của gói nền **mỗi blob một lần**, tính blake3 trên chính các byte đó, rồi kiểm (giải mã,
xác thực, `validate`) đúng các byte ấy; trả `BaseInput { manifest, index, index_blake3, manifest_blake3 }`. Không đọc
lại blob lần hai (thư mục đồng bộ có thể đổi giữa hai lần đọc). Gói nền là gói tăng dần (`base` có giá trị) → lỗi.
Không băm khối nền ở bước này (máy nguồn chỉ cần metadata).

**Ghi** — `write_package_incremental(sink, manifest, files, base: &BaseInput)` (và bản `_encrypted`). Trước mọi thao
tác ghi: mã gói mới khác mã gói nền (không phân biệt hoa thường) và thư mục đích của sink không phải thư mục gói nền
(bên gọi so đường dẫn đã chuẩn hóa; `FileSink` từ chối khi trùng).

- File ở manifest mới **không đổi** khi gói nền có mục `File` cùng `LogicalPath` (so như `validate`: cùng gốc, `rel`
  không phân biệt hoa thường) và cùng `size`, `modified_ft`, và đoạn luồng chính của mục đó trong index nền phủ đủ
  `size`. Không đọc file nguồn; chép các đoạn nền (đổi `item` sang id mới, `base = true`).
- Ngược lại đọc và ghi khối như hôm nay. Thứ tự, tất định, `prune` trước manifest giữ như ADR 0006, 0015: chạy lại
  với cùng gói nền và cùng lần quét cho ra cùng khối.
- So theo cỡ + ngày sửa (như robocopy mặc định); `FileItem.blake3` không điền trong ADR này (mục Phương án đã loại).
- Gói tăng dần ghi vào **thư mục riêng** (mã gói mới); writer không bao giờ ghi hay `prune` thư mục gói nền.

**Đọc** — `PackageReader::open_with_base(source, base_source)` và `open_encrypted_with_base(.., key, base_key)`:

1. Mở manifest gói tăng dần (kiểm bước 1 mục 3; gói mã hóa: xác thực).
2. Dựng gói nền như `BaseInput::open*` và so `index_blake3`, `manifest_blake3` với `base` (sai → `BaseMismatch`, "gói
   nền không khớp với gói tăng dần").
3. `validate(manifest, index, Some(&base.index))` (bước 2 mục 3).
4. Đọc luồng: đoạn `base = true` lấy khối từ `base_source`, kiểm băm khối theo index nền như mọi khối.

`check_complete_with_base`: khối của gói tăng dần kiểm như hôm nay; **mọi khối nền được mượn cũng băm lại đủ** (byte
thật, như ADR 0015 đòi cho gói rõ) trước khi gói được báo sẵn sàng (`done` qua mạng, `PackageReady`, bước nhập từ ổ
rời). Như vậy hỏng khối nền bị bắt trước khi sửa máy, không phải giữa lúc áp. Chi phí: đọc lại phần gói nền được mượn
một lần trên đĩa máy đích hoặc ổ rời (mục 8). Bên không có mật khẩu (máy nhận qua mạng, chờ đồng bộ P6-3) làm như ADR
0015 mục 5: so băm byte lưu của hai blob nền với `base` sau khi đã có manifest rõ, hoặc, với gói mã hóa, chỉ kiểm khối
theo index và để phần so `base` cho bước mở bằng mật khẩu (`Completeness::ReceivedUnverified`). `PackageSource` không
đổi.

**Mã hóa (ADR 0015)**: gói tăng dần mã hóa ⇔ gói nền mã hóa; trộn → lỗi. Một mật khẩu cho cả hai: khóa gói nền suy
từ cùng mật khẩu và **mã gói nền** (salt theo `package_id`), nên mở gói tăng dần mã hóa chạy Argon2id hai lần. Mật
khẩu sai báo một lỗi chung như ADR 0015.

**Mở khóa khi chưa biết gói nền, dấu `Pin`** (sửa 2026-12-12, P6-3 (a2), làn M) — ổ rời không có `state.json`: mã
gói nền nằm trong manifest đã mã hóa, nên bên nhập chưa biết gói nền trước khi có khóa.

- `unlock_find_base(source, &Password, find)` → `Unlocked::Full { key, pin }` hoặc `Unlocked::Incremental { keys,
  base_source }`. Thứ tự: giới hạn cỡ và bước 1 của index → header manifest (tham số Argon2 trong giới hạn) → Argon2
  lần một → giải mã → gói đầy đủ thì `validate` và **không gọi `find`**; gói tăng dần thì kiểm manifest và mã gói của
  index **trước** `find(&base)` (không byte nào của gói nền được đọc trước khi có khóa gói này) → trộn mã hóa → mã gói
  và băm hai blob nền so với `base` **trước** Argon2 lần hai (`BaseMismatch`) → Argon2 lần hai → `validate` với index
  nền. Argon2 tuần tự, tối đa hai lần. `unlock_with_base` đi cùng đường (`find` trả nguồn đã cho).
- Gói nền đúng byte `base` tham chiếu mà không mở được bằng mật khẩu đã mở gói tăng dần →
  `UnlockError::BaseWrongPassword(mã gói nền)`: mật khẩu khác hoặc thông tin khóa gói nền hỏng (không phân biệt được,
  ADR 0015 mục 6). Bên gọi đếm lần sai theo **mã gói nền**, cùng bộ đếm và cách đặt lại với `Unlock`/`ImportFrom`
  (ADR 0015 mục 7), và báo ra ngoài như gói nền không khớp (`ErrorCode::BaseMismatch`, CLI mã 9). Một gói tăng dần tự
  tạo trỏ vào gói nền thật vì thế không thành cách dò mật khẩu gói nền. Hệ quả chấp nhận: người cầm ổ rời có thể khóa
  việc dùng gói nền P sau `MAX_UNLOCK_FAILURES` lần (không mất dữ liệu; khởi động lại agent thì đặt lại).
- `Pin { index_blake3, manifest_blake3, base }`: blake3 của byte `index.json` và `manifest.json` đúng như lưu (gói mã
  hóa: bản mã), cùng `base` đã xác thực. Có ở `unlock_pinned`, `UnlockedWithBase.pin`, `unlock_find_base` và
  `plain_pin` (gói rõ). Các hàm đọc lại `PackageReader::open_pinned`, `open_encrypted_pinned`,
  `open_with_base_pinned`, `open_encrypted_with_base_pinned`, `check_complete_with_base_pinned` so byte vừa đọc với
  dấu **trước** khi parse hay giải mã: gói bị tráo trên ổ rời sau khi mở khóa (cùng mã, cùng mật khẩu, kể cả thay bằng
  JSON hỏng) → `BaseMismatch("gói đã đổi sau khi mở khóa")`. Gói nền được khóa qua `base`: khi đọc bằng khóa, băm hai
  blob nền so với `base` trước khi giải mã manifest nền; `check_complete_with_base_pinned` với gói mã hóa (không có
  mật khẩu) so với `pin.base`.
- Dấu chỉ khóa byte của index và manifest. Khối không nằm trong dấu: lúc áp, **mỗi khối** (của gói tăng dần và khối
  mượn của gói nền) được kiểm lại khi đọc — cỡ + băm theo index đã khóa (`stored_matches`), rồi thẻ GCM với gói mã
  hóa — không chỉ ở `check_complete_with_base`. Khối hỏng giữa hai bước → lỗi đọc, không ra byte sai (test
  `modified_base_chunk_is_caught` cho gói rõ, `every_chunk_is_rechecked_when_reading_encrypted_incremental` cho gói mã
  hóa).

### 5. Gói nền gửi trước (`presync`)

- Máy nguồn chọn "Gửi trước (chưa bàn giao)": gói ghi `presync = true`. Máy đích nhận như gói thường, giữ thư mục gói,
  **không** mở bước chọn/áp: GUI hiện "Đã nhận bản gửi trước từ <máy>, chờ ngày bàn giao". Vẫn có nút "Áp bản này"
  (hỏi xác nhận) cho trường hợp không có ngày bàn giao (máy cũ hỏng). Gói **mã hóa** chưa mở khóa (nhận qua mạng):
  máy đích chưa biết tên máy nguồn hay gói có phải gửi trước không, GUI chỉ hiện màn nhận gói mã hóa chung ("Đã nhận
  gói (đã mã hóa)"); tên máy và màn chờ gửi trước chỉ hiện sau khi `Unlock` xác thực (mở sớm là tùy chọn, ADR 0015
  mục 7).
- Đường ổ rời/đám mây: gói thường (không `presync`) chưa áp cũng làm gói nền được. Đường mạng: máy nguồn bắt buộc
  `presync = true` sau khi tự giải mã manifest (mục 6). Gói **đang áp hoặc đã áp** không làm gói nền được: máy
  đích từ chối gói tăng dần với lỗi `BaseAlreadyApplied` ("Gói gửi trước đã được áp; hoàn tác lần áp đó rồi nhận
  lại"), vì áp chồng sẽ đụng các hạn chế ở mục Bối cảnh.
- Một gói nền chỉ cho **một** gói tăng dần áp (sửa 2026-12-12, lead chính chốt): gói tăng dần chỉ mang phần khác so với
  gói nền, không so với gói nền cộng một gói tăng dần khác, nên áp chồng sẽ trộn lẫn. Gói nền đã bị một gói tăng dần
  khác dùng (`applying`, `applied` **hay `rolled_back`**, kể cả gói đó đã dọn) thì: bên áp (`use_base`, sau khi đã ghi
  `applying` của chính mình — hai gói đua nhau thì nhiều nhất một gói đi tiếp) và `Unlock`/`import` từ chối
  `BaseAlreadyApplied` / mã 2; bên nhận (`base_candidate`, `hold_base`) không cho làm nền, máy nguồn gửi bản đầy đủ
  ngay. `rolled_back` cũng chặn cho đơn giản. Gói tăng dần chưa áp mà gói nền đã bị gói khác dùng không bao giờ áp được
  nữa, nên không giữ gói nền khi dọn (`base_of_unapplied`).
- Trạng thái áp không suy từ sự có mặt của `reports\<mã>\` (báo cáo được ghi cả cho lần áp lỗi, và còn lại sau hoàn
  tác). Agent và CLI đích ghi trạng thái bền cho từng gói đã nhận, `state.json`:
  `{ via: "network" | "drive", received_unix, encrypted, base: Option<mã>, apply: "none" | "applying" | "applied" |
  "rolled_back", opened: Option<{ manifest_blake3, index_blake3, source_hostname, created_unix, presync }> }` (sửa
  2026-12-11, P6-1b: gói mã hóa không lộ manifest trước khi mở khóa, nên `source_hostname`/`presync` không ghi được
  lúc nhận). `apply` đổi sang `applying` khi `start` mở journal cho gói đó, `applied` khi xong, `rolled_back` khi hoàn
  tác thành công. Làm gói nền được khi `none` hoặc `rolled_back`.
  - `base`: mã gói nền theo `open.base` lúc nhận (chưa xác thực; `Unlock` đòi `manifest.base` khớp hai chiều).
  - `opened`: ghi khi đọc được manifest đã xác thực — lúc nhận với gói rõ, lúc `Unlock` thành công với gói mã hóa
    (ADR 0015 mục 7). Băm là băm byte `manifest.json`/`index.json` đã xác thực; băm trên ổ khác thì coi như chưa có
    `opened`. `opened` **chỉ để hiển thị** (`ListReceived`, tên máy trong danh sách gói nền), không dùng để chọn gói
    nền (mục 6). Nhận lại cùng mã không đặt lại `apply`; gói đang áp/đã áp hoặc đang là nền của lần nhận dở thì không
    nhận đè.
  - Chặn nhận đè **ngay ở `open`**, trước khi ghi byte nào (`set_open_check`, agent và CLI): `applying` → `Applying`;
    `applied` hay `state.json` hỏng → `Applied`; gói là nền của gói tăng dần chưa áp → `InUseAsBase`. Chặn **sau khi
    nhận xong** chỉ còn là lớp dự phòng (không mở, không áp bản vừa nhận, giữ nguyên `state.json`, `Warning` câu cố
    định chỉ kèm mã gói).
  - Mở khóa sớm ở máy đích là **tùy chọn** (lead chính, 2026-12-11): nhận xong gói mã hóa, GUI hiện "Đã nhận gói (đã mã
    hóa)" (`Event::PackageLocked`), không bắt hỏi mật khẩu ngày gửi trước; người dùng mở bằng `Unlock` khi muốn xem
    hoặc áp. Ngày bàn giao, máy đích nhập mật khẩu **một lần** cho gói tăng dần (`unlock_with_base` mở cả gói nền).
  - Nằm dưới thư mục dữ liệu của agent (`%ProgramData%\TransferOS\packages\<mã>\state.json`, không trong thư mục gói),
    DACL như journal: chỉ Administrators + SYSTEM (ADR 0007, 0008). Ghi bền: file tạm cùng thư mục, flush, đổi tên đè.
    Không chứa gì ngoài các trường trên: không mật khẩu, khóa hay thứ gì dẫn xuất từ mật khẩu.
  - **Mọi lần ghi qua `ReceivedStore::update`** (sửa 2026-12-12, P6-3 (a2)): đọc–sửa–ghi dưới khóa độc quyền theo
    mã, `packages\<mã>\state.lock` (file rỗng, mở như bên dọn của `held.lock`: đọc + ghi, chia sẻ 0, không đi theo
    reparse point). Bận thì thử lại tới 2 s rồi báo bận ("đang được chương trình khác ghi"); không bao giờ ghi khi
    chưa có khóa. `set_apply`, `set_opened`, `record_received`, dấu dọn của `remove_received` chỉ đổi trường của mình
    trên bản đọc **dưới khóa**, nên agent và `tos-cli` (hay hai luồng) ghi cùng gói không làm mất trường của nhau.
    `record_received` kiểm lại "đang/đã áp, hay `state.json` hỏng" dưới khóa (từ chối, không xóa thư mục gói) và giữ
    `apply` đang có; chỉ xóa thư mục gói tăng dần vừa nhận khi đã kiểm dưới khóa mà lần ghi lỗi, bận
    thì giữ. Thứ tự khóa: journal (ADR 0018) → `held.lock` → `state.lock`; `state.lock` luôn trong cùng, chỉ giữ
    trong lúc đọc–sửa–ghi: trong đó không lấy khóa khác, không chạy Argon2, không gọi mạng. `state.lock` khác
    `held.lock`: giữ cái này không chặn lấy cái kia. Đọc không cần khóa (file được thay nguyên tử).
  - Đọc hỏng hoặc thiếu → coi như không có `state.json` (không panic) và **coi như có thể đã áp** (không làm gói nền
    được, không có trong `ListReceived`, `Unlock` từ chối), không đoán `none`. Ngoại lệ duy nhất: **gói ổ rời áp
    trước (a2)** (thiếu `state.json` vì bản trước chưa ghi mục `drive`) **và** marker `journal\package.txt` không chỉ
    gói đó → chưa áp trên máy này.
  - **Mục `via = drive`** (sửa 2026-12-12, P6-3 (a2) PR 3b, phương án A): áp một gói từ ổ rời (CLI `import --from`,
    agent `Start` sau `ImportFrom` ngoài thư mục nhận), đầy đủ hay tăng dần, ghi `state.json` của chính gói đó qua
    `update`, **sau khi** đã cầm journal: thiếu → tạo `{ via: drive, received_unix: lúc áp, encrypted, base: mã P
    (chữ thường) theo manifest đã xác thực, apply: applying, removed_unix: None }`; đã có `via = drive` → giữ mọi
    trường, chỉ đổi `apply`; `xong` → `applied`, hoàn tác → `rolled_back` như đường mạng. Từ chối trước khi đụng máy
    thì trả `apply` về đúng giá trị cũ (mục vừa tạo thì xóa, như chưa từng áp). Không bao giờ xóa hay dọn gói trên ổ
    rời (kể cả gói nền). Nhập lại một gói ổ rời đã `applied` (hay `rolled_back`) **vẫn áp lại được**, có chủ ý: người
    dùng cầm ổ và chủ động chọn áp lại (ADR 0017, máy cũ hỏng). Đường mạng thì khác: gói đã áp không được nhận đè hay
    mở lại (`open_check`). Đây không phải lỗi; kiểm đối xứng vẫn chặn áp chồng gói tăng dần với gói nền của nó.
  - **Trùng mã giữa hai đường**, từ chối cả hai chiều: áp từ ổ rời gặp mục `via = network` → mã 2 / `BadRequest` ("đã
    nhận qua mạng trên máy này; nhập từ thư mục nhận"), không đụng `state.json`; nhận qua mạng gặp mục `via = drive` →
    `open_check` từ chối (`NoOpen::Applied`), `record_received` kiểm lại dưới khóa (mục `drive` tạo sau `open_check`):
    từ chối, xóa thư mục gói tăng dần vừa nhận như lần ghi lỗi. `state.json` hỏng → từ chối ở cả hai chiều.
  - **Kiểm đối xứng** (P6-3 (a2)), cả CLI và agent, cả hai đường, **sau khi** ghi `applying` của chính gói (hai bên đua
    nhau thì mỗi bên ghi trước rồi mới kiểm, nên nhiều nhất một bên đi tiếp). Gói tăng dần T trên P → mã 2 /
    `BaseAlreadyApplied` khi `state.json` của P đang áp, đã áp hay hỏng (P đã hoàn tác thì làm nền được, như trên); khi
    thiếu mà marker journal chỉ P **và** journal còn bước (gói ổ rời áp trước (a2), chưa giữ kết quả hay hoàn tác; marker
    của journal trống có thể của một lần áp bị từ chối trước khi đụng máy); hoặc P đã làm nền cho gói tăng dần khác. Gói **đầy đủ** P (ổ rời, **và mới cho cả đường
    mạng**) → mã 2 / `BaseAlreadyApplied` ("áp chồng sẽ trộn lẫn") khi một gói tăng dần đã dùng P làm nền (đang áp, đã
    áp hay đã hoàn tác). Marker journal đọc **trước khi** mở journal cho lần áp này (mở journal trống ghi mã gói mới vào
    marker).
  - **Lọc theo `via`**: giữ dữ liệu trong thư mục nhận (`base_of_unapplied`: chỉ dọn/nhận đè gói nền khi không còn gói
    tăng dần chưa áp giữ nó) chỉ đếm gói giữ `via = network`, vì mục `drive` không có dữ liệu trong thư mục nhận. Lịch
    sử áp (`consumed_as_base_by_other`, `settled_base_of_other`) đếm **mọi** `via`, cố ý: cùng mã gói nền là cùng nội
    dung, áp chồng trộn lẫn bất kể đường nào. `ListReceived`, danh sách gói nền và `Fetch` vẫn chỉ lấy `via = network`.
  - **Không hồi tố**: gói ổ rời đã áp trước (a2) không có mục `drive`; kiểm đối xứng với các lần áp đó chỉ còn marker
    journal, mà marker mất sau `accept` hay lần chuyển sau. Không dựng lại mục từ `reports\` hay journal cũ.
- Sau khi áp xong gói tăng dần (không lỗi), máy đích dọn cả thư mục gói tăng dần và gói nền như hôm nay dọn gói đã áp
  (chỉ gói trong thư mục nhận; gói trên ổ rời không bao giờ bị dọn). Hoàn tác không cần gói nền.

### 6. Máy nguồn lấy manifest và index của gói nền từ chỗ gói nền đang nằm (máy nguồn không giữ trạng thái)

Máy nguồn chỉ đọc (AGENTS.md): không cất manifest đã gửi trên máy nguồn. Manifest nền (có bí mật, ADR 0008) được đọc
từ nơi gói nền đang nằm:

- **Ổ rời / thư mục đám mây**: gói nền nằm trên cùng ổ hoặc cùng thư mục đồng bộ. Bên xuất nhận `base_dir`; GUI tự tìm
  trong thư mục đích các gói **đủ**, không tăng dần, cùng `source.hostname`, đề xuất gói mới nhất.
- **Mạng** (làn T, giao thức bản 4). Danh tính TLS sinh mới mỗi lần tạo `NetSender`/`NetReceiver` và ghim chỉ nằm
  trong RAM (ADR 0004), nên **không có danh tính nào sống qua ngày**: không ràng gói nền với vân tay máy đã gửi nó.
  Quy tắc thay thế:
  - Gửi tăng dần qua mạng luôn bắt đầu bằng **ghép đôi mới có so mã 6 số** (`hello { commit: Some }`), tức có người
    xác nhận trên cả hai màn hình trong lần kết nối đó. Nối lại máy đã ghim (`commit: None`) trong cùng lần chạy vẫn
    dùng được cho kết nối đã ghép bằng mã.
  - **Chỉ gói gửi trước đã mã hóa làm gói nền qua mạng được** (quyết định của lead chính): manifest gói rõ chứa bí mật
    (ADR 0008) nằm trên máy đích nhiều ngày, mà `Fetch` mở cho bất kỳ máy nào được xác nhận mã; với gói mã hóa máy lạ
    chỉ thấy bản mã. Gói `presync` không mã hóa không vào danh sách `Info`, `Fetch` nó → `Nack`; máy nguồn báo "Bản gửi
    trước chưa mã hóa, không dùng làm nền qua mạng được; gửi lại bản đầy đủ." Vì vậy agent nguồn từ chối
    `start { presync: true }` không mật khẩu bằng `BadRequest` (Lead-P6 chốt 2026-12-11, P6-1b): gửi trước qua mạng
    luôn mã hóa; gửi trước không mã hóa chỉ qua ổ rời hoặc thư mục đám mây.
  - Chỉ khi đã ghép bằng mã, `Info` (JSON do agent đích dựng) mới thêm danh sách **gói có thể làm nền** (phương án B,
    lead chính duyệt 2026-12-11; máy đích không cần mở khóa trước): theo `state.json` (mục 5) gói `via = network`,
    **mã hóa**, `base = None` (không tăng dần), gói đủ, `apply` là `none`/`rolled_back`; tối đa 16 gói (`MAX_BASE_CANDIDATES`), mới nhận trước
    (`ListReceived` vẫn tối đa 64). Agent cắt ở 16 trước khi đưa transport; transport vẫn từ chối danh sách vượt 16 và
    agent báo câu cố định (không để ghép đôi dừng mà không rõ lý do).
    Máy đích chưa mở khóa thì không biết `presync`: máy nguồn kiểm (gạch dưới). Mỗi gói
    `{package_id, created_unix, source_hostname}`: có `opened` thì lấy từ đó; chưa mở thì `created_unix =
    received_unix`, `source_hostname = ""` (GUI máy nguồn hiện tên từ manifest nó tự giải mã). Chỉ để người dùng nhận
    ra, không phải để phân quyền. Cùng một hàm điều kiện cho danh sách, `Fetch` và `Open { base }`, kiểm lại ở từng lần.
  - **Máy nguồn chỉ dùng gói làm nền khi** `manifest.json` + `index.json` lấy bằng `Fetch` giải mã và xác thực được
    bằng **đúng mật khẩu của lần `Start` này** (`BaseInput::open_encrypted`), và manifest có `presync = true`,
    `base = None`, `package_id` trùng mã trong danh sách. Thiếu một điều kiện → máy nguồn phát `Warning` câu cố định
    "Không dùng được bản gửi trước trên máy mới làm nền (khác mật khẩu, hoặc không phải bản gửi trước); gửi bản đầy
    đủ." rồi gửi gói đầy đủ (`Open` không `base`); không thử mật khẩu khác, không hỏi lại (gói nền và gói tăng dần
    cùng mật khẩu, máy đích nhập một lần). Lần thử này không tính vào bộ đếm sai của máy đích (ADR 0015 mục 7), và
    không thông điệp mạng nào cho biết lý do (sai mật khẩu hay không phải gói gửi trước).
  - Băm trong `BaseRef` (mục 2) máy nguồn tính trên **byte `Fetch` trả về**, tức byte đúng như lưu trên ổ máy đích
    (`manifest.json` là bản mã, `index.json` rõ). Máy đích đọc lại đúng các byte đó từ `incoming\<mã nền>` khi
    `BaseInput::open_encrypted`/`unlock_with_base` (ngày bàn giao), nên băm khớp khi gói nền không đổi; khác →
    `BaseMismatch`.
  - **Không chạy Argon2 trong lúc giữ kết nối chờ `Open`** (điều kiện lead chính cho P6-1b): máy nhận chỉ chờ `Open`
    tới `idle`. Khóa gói nền suy theo mã gói nền, nên máy nguồn chỉ dẫn xuất được sau `Fetch`. Trình tự: (1) dẫn xuất
    khóa cho gói tăng dần mới (theo mã gói mới) **trước** khi nối; (2) nối, `Fetch` manifest + index của gói nền, rồi
    **bỏ kết nối**; (3) dẫn xuất khóa gói nền, giải mã, kiểm `presync`/`base`/mã (gạch trên) khi không giữ kết nối
    nào; (4) nối lại máy đã ghim (`commit: None`; danh sách gói nền giữ theo `grants` của lần ghép bằng mã, P6-1c) rồi
    `Open { base }` (hoặc `Open` gói đầy đủ khi gói nền không dùng được). Đứt giữa (2) và (4) thì lặp lại (2) như
    `Fetch` đứt giữa chừng.
  - Sau `Info`, máy nhận chờ `Fetch` **hoặc** `Open` (trước đây chỉ `Open`). `Fetch { package_id, name }` (S→R,
    `name` ∈ {`manifest.json`, `index.json`}) chỉ hợp lệ cho gói có trong danh sách vừa gửi; máy nhận trả `Put` +
    `Seal` như chiều gửi (byte đúng như lưu, gói mã hóa vẫn là bản mã, trần `MAX_METADATA_BLOB`), hoặc `Nack` có lý
    do; nhiều `Fetch` nối tiếp được; chờ theo `idle` như chờ `Open`; đứt giữa chừng thì kết nối lại và `Fetch` lại
    (không có trạng thái dở). Máy đích hiện "Máy <tên> đang đọc danh sách file của bản gửi trước" khi trả `Fetch`.
  - `tos-transport` công khai trên `PairedLink`: `base_candidates() -> &[BaseCandidate]` và
    `fetch(&mut self, package_id, name) -> Result<Vec<u8>, Error>`, gọi được trước `open`; agent đích cung cấp danh sách
    và byte qua callback nhận ngữ cảnh kết nối (đã ghép bằng mã hay chưa), không phải `FnMut()` như `InfoFn` hôm nay.
  - `Open` thêm `base: Option<String>`; máy nhận không có gói nền đủ, gói nền không có trong danh sách của kết nối
    này, hoặc gói nền đã áp → `Reject` có lý do. Sai phiên bản (3 với 4) dừng ở `hello` như ADR 0011.
  - Máy nhận từ chối `Open` theo **mã gói** (sửa 2026-12-11, lead chính duyệt 2026-12-11): gói cùng mã đang áp, đã áp
    (hoặc không chắc là chưa áp), hoặc đang là nền của một lần nhận dở (mục 5) → `RejectOpen { reason }` với `reason`
    ∈ {`applying`, `applied`, `in_use_as_base`} (enum cố định, không chuỗi tự do hay đường dẫn), rồi cắt kết nối,
    trước khi ghi byte nào vào thư mục gói. Agent đích cấp qua `NetReceiver::set_open_check`; chưa đặt thì nhận như
    trước. Thông điệp mới của giao thức 4 (chưa phát hành), không nâng bản.
  - Rủi ro còn lại: một máy khác được người ở máy đích xác nhận mã 6 số đọc được **bản mã** manifest và index (rõ) của
    gói gửi trước; không có mật khẩu thì không lộ nội dung manifest. Từ phương án B danh sách gồm cả gói mã hóa không
    phải gửi trước (máy đích không phân biệt được khi chưa mở): máy đó cũng đọc được bản mã manifest và index rõ của
    các gói ấy (index lộ cấu trúc, cỡ, ADS theo ADR 0015 mục 5), và thử mật khẩu offline trên bản mã đã lấy (chỉ Argon2
    làm chậm).
  - Log của `Fetch` và `base_candidates` (cả hai máy) chỉ ghi `package_id` và số byte; không ghi tên máy nguồn, nội dung
    manifest hay index (ADR 0008, 0013 mục 9).
  - Gói gửi trước và gói tăng dần mã hóa đi qua mạng (sửa 2026-12-10, lead chính duyệt): mật khẩu nhận ở `Start`
    (`StartOptions.password`), chỉ dùng ở máy nguồn, **không bao giờ đi qua dây**; dọn khối thừa bằng thông điệp
    `Prune` của giao thức bản 4, cùng lần nâng với `Fetch`. Chi tiết: ADR 0015 mục 1 và 7.
- GUI nguồn mặc định bật mã hóa cho "Gửi trước" trên **mọi** đường. Ổ rời/đám mây không mã hóa vẫn được, kèm cảnh báo
  ADR 0008 như gói thường.
- Máy nhận qua mạng giữ thư mục gói đã xong khi gói mới tới (đã đúng theo ADR 0011 mục 3); thêm: không dọn gói đang là
  gói nền của gói đang nhận.
- **Thư mục đám mây (P6-3)**: chờ đồng bộ của gói tăng dần chờ cả các khối nền được mượn (có mặt, đủ cỡ, không còn là
  placeholder), không chỉ khối của chính gói.

Dò "đổi" trên máy nguồn chạy trong bước ghi gói (mục 4), không trong `Scan`: `Scan` và `SetPlan` không đổi.

### 7. IPC, CLI, GUI (sau PR hợp đồng; theo thứ tự 0013 → 0014 → 0016)

- `tos-ipc`: `ExportTo { .., base_dir: Option<String>, presync: bool }`; máy nguồn qua mạng: `Start` nhận
  `base: Option<String>` và `presync: bool` (hoặc trường tương đương trong `SetPlan`; làn M chọn khi viết PR hợp đồng,
  không đổi ý ADR); `ImportFrom { dir, base_dir: Option<String> }` (mặc định tìm gói nền cùng thư mục cha theo mã);
  `Event::PackageReady` thêm `base: Option<String>`, `presync: bool`; `TargetInfo` thêm danh sách gói nền dùng được
  (mục 6). `ErrorCode` thêm `BaseMissing`, `BaseMismatch`, `BaseAlreadyApplied`. Tạo lại `docs/schema/`.
  Máy đích (sửa 2026-12-11, P6-1b; ADR 0015 mục 7): `Call::Unlock { package_id, password }` mở gói mã hóa đã nhận qua
  mạng; `Event::PackageLocked { package_id }` khi nhận xong gói mã hóa; `Call::ListReceived` → `Reply::Received`
  (tối đa 64 `ReceivedPackage { package_id, received_unix, encrypted, incremental, apply, opened }`, chỉ qua pipe)
  để GUI hiện lại gói đã nhận sau khi khởi động lại.
- `tos-cli` (ADR 0017): `export --base <thư mục>` / `--presync`, `send --base <mã>` / `--presync`, `receive` nhận
  gói tăng dần khi có gói nền; cấu hình TOML thêm `[transfer] presync`, `base` (ADR 0017 cập nhật mục cấu hình khi
  cài). Mã thoát: thiếu/không khớp gói nền → 9 (gói hỏng/thiếu), gói nền đã áp → 2.
  Đã cài phía máy nguồn ổ rời (sửa 2026-12-12, P6-3 (a2) PR 3a): `export --presync` / `--base <thư mục>`,
  `[transfer] presync` và khóa riêng `[transfer] base_dir` (chỉ export; ADR 0017 mục 5); agent `ExportTo { base_dir,
  presync }`. Một hàm kiểm chung `tos_core::export_base::open_export_base`: tên thư mục là mã gói nền, không liên
  kết, mã hóa theo gói nền thật, khối nền có mặt và đúng cỡ; lỗi trước khi lấy bản quét (agent: `BadRequest`,
  `PasswordRequired`, `WrongPassword`, `BaseMismatch`, `BaseMissing`). Agent `ExportTo` **đếm** lần sai mật khẩu gói
  nền (lead chính chốt ở #180: agent chạy quyền admin, `base_dir` do bên gọi IPC đưa, không để agent thành chỗ thử
  mật khẩu gói ở nơi bên gọi không đọc được): chung `unlock_failures` theo mã P với `Unlock`/`ImportFrom`, đủ
  `MAX_UNLOCK_FAILURES` → `TOO_MANY_WRONG` trước Argon2, mở được thì xóa bộ đếm, thiếu mật khẩu không tính. CLI không
  đếm (người chạy CLI đọc được ổ, dò mật khẩu ngay trên ổ được). Câu lỗi có đường dẫn chỉ ở lời đáp IPC và màn hình
  CLI; nhật ký chỉ mã P và loại lỗi. Câu lỗi không chép giá trị trong file gói nền (mã gói chỉ in khi hợp lệ, lỗi
  của tos-package thay bằng câu cố định theo loại). Tiến độ xuất tính theo byte phải ghi (bỏ phần mượn).
  Đã cài phía máy mới ổ rời (sửa 2026-12-12, P6-3 (a2) PR 3b): CLI `import --from` và agent `ImportFrom { dir,
  base_dir }` nhận gói tăng dần. Gói nền tìm ở `cha(dir)\<P chữ thường>`, hay ở `base_dir` (chỉ agent; tên thư mục phải
  là P, không phân biệt hoa thường, khác → `BaseMismatch`; gói đầy đủ thì bỏ qua `base_dir`); một hàm chung
  `tos_core::import_base::find_base` (mã P hợp lệ, không liên kết; thiếu → `BaseMissing` / mã 9). Gói nhập từ thư mục
  nhận không tìm gói nền cạnh gói (gói nền theo `state.json`). Có dấu `Pin` thì `check_complete_with_base_pinned` băm
  lại mọi khối của gói tăng dần và mọi khối nền được mượn **trước** `PackageReady` / trước khi áp. Agent giữ `Pin` của
  lần mở; `Start` mở lại gói theo dấu đó **trước** khi đọc marker, mở journal hay tạo hồ sơ (gói hay gói nền bị tráo
  → từ chối, báo nhập lại). Mật khẩu gói tăng dần đúng mà không mở được gói nền (`BaseWrongPassword(P)`) → agent đếm
  theo **mã P** (chung `unlock_failures` với `Unlock`/`ExportTo`, đủ lần thì từ chối trước Argon2 lần hai), báo
  `BaseMismatch`; mở được thì xóa bộ đếm của cả gói lẫn P. CLI không đếm (như `ExportTo`). Gói `presync` từ ổ rời:
  agent báo `presync = true` (GUI hiện màn chờ), CLI vẫn áp (máy cũ hỏng, ADR 0017). Nhật ký chỉ mã gói và loại lỗi;
  câu lỗi không chép giá trị trong file gói.
- **Hai tổng byte tách nhau**: `Open.total_bytes` hôm nay vừa là tổng tiến độ vừa là đầu vào kiểm chỗ trống. Từ bản
  4: `Open { total_bytes, apply_bytes, .. }` với `total_bytes` = byte gốc **phải truyền** (tiến độ; đoạn mượn không
  tính), `apply_bytes` = byte gốc **sẽ ghi khi áp** (mọi luồng, gồm phần mượn; kiểm chỗ trống). Gói thường: hai số
  bằng nhau. `Event::PackageReady.total_bytes` giữ nghĩa byte sẽ áp; tiến độ gửi/xuất ở máy nguồn tính theo byte phải
  truyền.
- GUI: chọn "Gửi trước" / "Bàn giao" ở màn xuất và màn gửi; màn chờ ở máy đích (mục 5).

### 8. Giới hạn đã biết

- File đổi nội dung mà giữ nguyên cỡ và ngày sửa (công cụ đặt lại mtime) bị coi là không đổi và nhận bản cũ. Chấp nhận
  như robocopy/rsync mặc định; chế độ so băm là tùy chọn sau P6-7 (mục Phương án đã loại). GUI (màn "Bàn giao") và tài
  liệu IT ghi rõ giới hạn này.
- Hôm bàn giao máy đích vẫn **áp toàn bộ** (giải nén và ghi mọi file từ gói nền trên đĩa máy đích hoặc ổ rời), và
  trước đó băm lại các khối nền được mượn (mục 4): phần gói nền được đọc hai lần. Phần tiết kiệm là thời gian đọc/nén
  ở nguồn và thời gian truyền, không phải thời gian áp.
- Gửi tăng dần qua mạng cần ghép đôi lại bằng mã 6 số (mục 6), kể cả khi hai máy đã ghép hôm gửi trước.
- Máy đích (mạng, đám mây) giữ gói nền tới ngày bàn giao: cần chỗ trống cho gói nền cộng dữ liệu đã áp, như hôm nay
  với gói nhận qua mạng.
- Gói nền phải còn nguyên tới khi áp xong gói tăng dần; mất hay hỏng khối nền → lỗi ở bước kiểm (mục 4), không áp dở.

## Ảnh hưởng

| Làn | Việc |
|---|---|
| M (`tos-model`, `tos-package`, schema) | PR mã P6-1a: `Manifest.base`, `presync`, `BaseRef`, `SCHEMA_VERSION` 4 (sửa test ghim số 3: `tos-ipc/tests/adr0009.rs`, `tos-model/tests/adr0010.rs`, `tos-package/src/setting_tests.rs`), `Segment.base`, `validate(.., base)`, `write_package_incremental`, `open_with_base`, `check_complete_with_base`, schema. Sau PR mã (M) của 0014. |
| C (`tos-core`, `tos-cli`, `tos-agent`) | P6-1b: bước ghi gói nhận gói nền; `state.json` từng gói và cập nhật khi start/xong/hoàn tác; agent nguồn/đích theo mục 5–7; CLI cờ và cấu hình. Sau P6-1a và PR hợp đồng IPC. |
| T (`tos-transport`) | P6-1c: giao thức bản 4 (`Fetch` sau `Info`, `Open.base`, `Open.apply_bytes`), `PairedLink::base_candidates`/`fetch`, callback info nhận ngữ cảnh kết nối, `FileSink::verify` với gói nền, chờ đồng bộ P6-3 tính khối nền, `Prune` và `NetSink::prune` (ADR 0015 mục 7). Sau P6-1a. |
| M (`tos-ipc`) | Các trường/mã lỗi mục 7, PR hợp đồng sau 0013, 0014. |
| U (`apps/gui`) | P6-1d: chọn gửi trước/bàn giao, màn chờ, chuỗi `vi.json`. Sau PR hợp đồng IPC. |

Cài đặt P6-1c (sửa 2026-12-10, lead chính duyệt): danh sách gói nền đi trong trường `Info.bases` của transport (không
trong JSON đích của agent), để transport tự chặn `Fetch` và `Open.base` theo danh sách của kết nối; agent máy gửi điền
`TargetInfo.base_candidates` từ `PairedLink::base_candidates()`. `NetReceiver::set_info` cũ giữ làm lớp bọc của
callback mới nhận ngữ cảnh kết nối (danh sách rỗng), nên agent chưa phải đổi trước P6-1b.

### Tương thích

- Manifest bản 1–3 đọc như trước (không có `base`, `presync`). Gói bản 4 không tăng dần đọc như gói thường.
- Bản cũ gặp gói bản 4 dừng ở kiểm phiên bản với lỗi rõ. Chưa phát hành bản nào nên không cần đường chuyển đổi.
- `PackageSource`, `PackageSink`, tên blob, định dạng khối và blob mã hóa không đổi.

## Kiểm tra (tiêu chí xong của P6-1a)

- Ghi gói nền, sửa một file (đổi cỡ), sửa một file giữ cỡ đổi ngày sửa, thêm một file, xóa một file, đổi ADS của một file
  không đổi nội dung → ghi gói tăng dần: chỉ khối chứa file đổi/mới và ADS được ghi; file không đổi không được mở
  (nguồn giả đếm lần mở); đọc gói tăng dần ra đúng byte của lần quét mới; file đã xóa không có trong manifest.
- Gói tăng dần không có khối nào (không đổi gì) mở và đọc được.
- Tất định: ghi lại gói tăng dần với cùng gói nền và cùng lần quét cho ra cùng byte từng blob.
- `open_with_base` từ chối: sai `index_blake3`, sai `manifest_blake3`, gói nền là gói tăng dần, đoạn `base = true` khi
  manifest không có `base`, khối nền không tồn tại, `offset + len` vượt `raw_size` nền, khối nền bị sửa (sai băm lúc đọc).
- Mã hóa: nền và tăng dần cùng mã hóa với một mật khẩu đọc được; trộn mã hóa/không mã hóa → lỗi; đổi `base` trong
  manifest mã hóa → lỗi xác thực.
- `validate` bản 4: `base`/`presync` ở bản < 4 bị từ chối; `base` trỏ chính nó, kể cả chỉ khác hoa thường, bị từ chối;
  `base` cùng `presync` bị từ chối; luồng cỡ > 0 không có đoạn nào bị từ chối (bản 3 vẫn qua như cũ); vẫn chạy
  `check_apps`.
- Gói tăng dần **mã hóa** mở được qua `unlock`/`open_encrypted_*`/`check_complete` (kiểm bước 1 không từ chối đoạn
  mượn); đoạn mượn trong gói không có `base` bị từ chối ở bước 2.
- `check_complete_with_base` phát hiện khối nền bị sửa một byte mà giữ nguyên cỡ.
- Ghi gói tăng dần vào chính thư mục gói nền (cùng mã khác hoa thường, hoặc cùng đường dẫn) bị từ chối, thư mục nền
  không bị đổi byte nào.
- `BaseInput::open` đọc mỗi blob nền đúng một lần (nguồn giả đếm lần đọc).
- Test phiên bản: đọc `1..=4`, bên ghi chỉ ghi 4.
- Test mã hóa dùng mật khẩu sinh tạm (như P6-2a), không hằng số trong mã ngoài vector định dạng.
- P6-1b/c (không thuộc P6-1a, ghi ở đây để làn T, C nhận): `Info` không liệt kê gói `presync` rõ; `Fetch` gói rõ →
  `Nack`; `Fetch` khi kết nối chưa ghép bằng mã → `Nack`; `state.json` hỏng/thiếu với gói nhận qua mạng → không làm gói
  nền được; `state.json` ghi bằng đổi tên (không còn file tạm sau khi ghi); log `Fetch` không chứa tên máy.
- P6-1b (phương án B, lead chính duyệt 2026-12-11), qua agent thật: gói gửi trước mã hóa **chưa từng mở** ở máy đích →
  ngày bàn giao máy nguồn `Fetch`, giải mã bằng mật khẩu của `Start`, gửi tăng dần → máy đích `Unlock` một lần → áp
  thành công. Máy nguồn: mật khẩu khác, manifest không `presync`, có `base`, hoặc mã không khớp danh sách → `Warning`
  câu cố định rồi gửi bản đầy đủ, bộ đếm sai của máy đích không đổi; danh sách gồm gói mã hóa chưa mở với
  `source_hostname` rỗng, không gồm gói tăng dần, gói rõ, gói đang áp/đã áp, tối đa 16 (`MAX_BASE_CANDIDATES`), mới
  nhận trước; `state.json` hỏng → coi như
  không có, không panic; `state.json` không chứa mật khẩu thử (test tìm chuỗi).
- P6-1b, không Argon2 khi giữ kết nối: qua agent thật với `idle` của máy nhận ngắn (ví dụ 30 giây, ngắn hơn thời gian
  dẫn xuất khóa trong bản debug), gửi tăng dần thành công; chứng minh không dẫn xuất khóa trong lúc máy nhận đang chờ
  `Open` (máy nhận không cắt vì quá `idle`, và/hoặc đếm lần dẫn xuất theo từng kết nối).
- P6-1b, `Unlock`: gói mã hóa mà không có mật khẩu → `PasswordRequired`, bộ đếm sai không đổi; gói rõ mà có mật khẩu →
  `BadRequest` "Gói này không mã hóa.", bộ đếm sai không đổi, gói đang mở giữ nguyên.

## Hệ quả

- Hôm bàn giao chỉ đọc, nén và truyền file đổi; với đường truyền chậm (Wi-Fi, đám mây) đây là phần lớn thời gian.
- Máy đích không đổi applier, journal, hoàn tác, chính sách trùng: rủi ro thấp, kiểm thử dồn vào `tos-package`.
- Đổi hợp đồng: manifest bản 4, index thêm một trường, IPC thêm trường và mã lỗi, giao thức mạng bản 4.
- Áp nhiều lớp (áp gói nền sớm rồi áp phần đổi) vẫn có thể làm sau bằng ADR khác; ADR này không chặn hướng đó.

## Phương án đã loại

- **Áp gói nền sớm rồi áp chồng phần đổi (nhiều lớp)**: hôm bàn giao áp nhanh hơn, nhưng cần journal và hoàn tác nhiều
  lớp, `Call::Accept` qua IPC, danh sách mục bị xóa theo khóa ổn định, applier phân biệt "bản do lần trước ghi" với
  xung đột thật, chính sách cho file người dùng đã sửa trên máy mới giữa hai lần. Rủi ro lớn ở phần sửa máy; để sau.
- **Khối theo nội dung (content-defined chunking)** để dùng lại khối giữa hai gói qua `has()`: đổi định dạng gói và
  ADR 0006, khóa mã hóa theo `package_id` vẫn không cho dùng lại khối; mượn theo đoạn cho cùng lợi ích với ít thay đổi.
- **Máy nguồn cất manifest đã gửi** (`%ProgramData%`): trái nguyên tắc máy nguồn chỉ đọc, manifest có bí mật cần ACL
  riêng; gói nền đã có sẵn manifest ở nơi nó nằm.
- **So băm từng file** (điền `FileItem.blake3` lúc ghi, hôm bàn giao đọc lại mọi file để so): đúng hơn nhưng đọc lại toàn
  bộ dữ liệu nguồn, mất phần lớn lợi ích; điền `blake3` còn làm `identical()` của applier băm file đích. Để làm chế độ
  tùy chọn sau nếu thử thực tế (P6-7) cho thấy cần.
- **Nhiều tầng** (tăng dần trên tăng dần): chuỗi khối qua nhiều thư mục, khó dọn và khó kiểm; so lại với gói nền đủ chỉ
  tốn thêm phần đổi tích lũy.

## Phản biện

Codex (`codex exec -s read-only`, 2026-12-10) nêu 11 điểm, sửa cả 11:

1. Mã gói chỉ khác hoa thường dùng chung thư mục → so không phân biệt hoa thường, từ chối thư mục trùng trước khi ghi.
2. Danh tính mạng không sống qua ngày → bỏ ràng buộc theo vân tay, buộc ghép đôi lại bằng mã (mục 6).
3. Agent không biết gói nhận từ máy nào → `state.json` mỗi gói, danh sách gói nền chỉ trong kết nối đã ghép bằng mã.
4. `crypt::validate_index` chạy trước khi giải mã manifest, từ chối mọi đoạn mượn → kiểm hai bước (mục 3).
5. Kiểm khối nền bằng cỡ không chặn được áp dở → băm lại mọi khối nền được mượn trước khi báo sẵn sàng.
6. `validate` hôm nay không đòi phủ mọi luồng → bản ≥ 4 đòi phủ mọi luồng cỡ > 0.
7. Suy "đã áp" từ `reports\<mã>\` sai sau hoàn tác → trạng thái áp bền trong `state.json`.
8. Thiếu API và trình tự `Fetch` → `PairedLink::base_candidates`/`fetch`, chờ `Fetch` hoặc `Open` sau `Info`.
9. `BaseInput` không dựng được từ reader hiện có mà không đọc hai lần → `BaseInput::open*` đọc mỗi blob một lần.
10. `Open.total_bytes` kiêm tiến độ và kiểm chỗ trống → tách `total_bytes` và `apply_bytes`.
11. Mô tả AAD sai → ghi rõ `base` được bảo vệ bởi thẻ xác thực của manifest, AAD giữ nguyên.

Lead chính duyệt (2026-12-10), kèm quyết định đã ghi vào các mục trên:

- Mục 6: chỉ gói gửi trước **đã mã hóa** làm gói nền qua mạng được; gói rõ không vào `Info`, `Fetch` → `Nack`. GUI mặc
  định bật mã hóa cho "Gửi trước" trên mọi đường.
- Mục 8: áp toàn bộ hôm bàn giao và băm lại khối nền: đồng ý; áp nhiều lớp để ADR sau. Tiêu chí cỡ + ngày sửa: đồng ý,
  so băm là tùy chọn sau P6-7; GUI và tài liệu IT ghi rõ giới hạn.
- Mục 5: `state.json` dưới thư mục dữ liệu agent, DACL như journal, ghi bền, đọc hỏng/thiếu = có thể đã áp (trừ đúng ca
  gói nhập từ ổ rời).
- Mục 6: log `Fetch`/`base_candidates` chỉ ghi mã gói và số byte.

Lead chính duyệt hợp đồng `Unlock` (2026-12-11, P6-1b), phương án B: gói nền qua mạng không cần máy đích mở khóa trước;
máy nguồn kiểm `presync`/`base`/mã gói sau khi tự giải mã bằng mật khẩu của `Start` (mục 6); `ListReceived` chỉ qua
pipe, tên máy nguồn chỉ khi gói đã mở; bộ đếm sai trong RAM, giới hạn ghi ở ADR 0015 mục 8; `state.json` không lưu thứ
dẫn xuất từ mật khẩu, đọc hỏng → coi như không có. Codex phản biện đề xuất (11 ý, đã sửa cả 11; ADR 0015 mục Phản biện
lần 4).
