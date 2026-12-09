# ADR 0015 — Mã hóa gói lưu trên đĩa (P6-2)

Trạng thái: đã duyệt · 2026-12-10 · lead chính · làn M (+ cài đặt ở làn T, C, U) · mã: `crates/tos-package/src/{crypt,write,read,lib}.rs`,
sau đó `crates/tos-transport/src/{lib,file}.rs`, `crates/tos-ipc/src/lib.rs`, `crates/tos-cli`, `crates/tos-agent`, `apps/gui`

## Bối cảnh

Gói (`manifest.json` + `index.json` + `chunks/*.zst`, ADR 0001, 0006) nằm nguyên văn trên ổ rời, và từ P6-3 nằm trong
thư mục OneDrive/Google Drive (tức là trên máy chủ của hãng đám mây). Manifest chứa bí mật: mật khẩu Wi-Fi, khóa
riêng PFX (ADR 0012), mục Credential Manager, token trong file cấu hình ứng dụng. ADR 0008 mục 5 tạm hiện cảnh báo cố
định "gói chưa mã hóa" mỗi lần lưu gói xuống đĩa, "cho tới khi có P6-2". KE-HOACH P6-2 chọn sẵn: AES-256-GCM, khóa
từ mật khẩu bằng Argon2id.

Ràng buộc từ mã hiện có:

- **Tiếp tục khi đứt dựa vào blob tất định** (ADR 0006 mục 2): `PackageSink::has(name, blake3)` so băm blob **đã
  lưu**; lần chạy lại phải sinh đúng byte cũ thì khối đã gửi mới được bỏ qua. `tos-cli export` chạy lại dùng lại mã
  gói của gói dở (`unfinished_package`), `send --resume <id>` cũng vậy, nhưng không có chỗ nào cất trạng thái khác giữa
  hai lần chạy.
- **Đường truyền kiểm gói mà không giải nén**: `FileSink::verify` (ADR 0011 mục 2, `done` = gói đủ và hợp lệ) mở gói
  bằng `PackageReader::open` và kiểm từng khối theo index; P6-3 chờ thư mục đồng bộ đủ khối cũng chỉ dựa vào index.
  Máy nhận qua mạng và bước chờ đồng bộ **không có mật khẩu**.
- `raw_len_of` (tiến độ, `tos-transport`) đọc cỡ gốc từ đầu khung zstd của khối.
- Kiểu công khai `PackageIndex`, `Manifest` và schema (`docs/schema/index.schema.json`, `manifest.schema.json`) là
  hợp đồng; đổi `tos-model`/`tos-ipc`/schema phải theo thứ tự gộp 0013 → 0014 → 0016 giữa ba lead P4–P6.

## Quyết định (đề xuất)

### 1. Phạm vi: mã hóa là tính chất của gói, mặc định bật khi gói nằm trên đĩa người khác giữ

- **Xuất ra ổ rời và thư mục đồng bộ (P6-3): mặc định mã hóa**, người dùng đặt mật khẩu. Tắt được nhưng phải chọn rõ
  (CLI `--no-encrypt`, GUI ô "Không mã hóa gói (không khuyến nghị)"); khi tắt, cảnh báo ADR 0008 mục 5 vẫn hiện.
- **Mạng (LAN/cáp): không mã hóa gói.** Đường truyền đã có TLS + mã 6 số (ADR 0004); gói nằm trong
  `incoming\<id>` trên ổ của chính máy đích và bị xóa sau khi xong (R-P1-9). Cảnh báo ADR 0008 mục 5 khi nhận qua mạng
  giữ nguyên. Định dạng cho phép gói mã hóa đi qua mạng (đường truyền chỉ thấy blob), nhưng P6-2 không thêm luồng hỏi
  mật khẩu cho `send`/`receive`.
- Mã hóa bảo vệ **bí mật và toàn vẹn đối với người không có mật khẩu**. Nó không xác thực người tạo gói: kẻ có ổ vẫn
  tạo được một gói **không mã hóa** khác. Vì vậy máy đích phải hiện rõ gói có mã hóa hay không (mục 7).

### 2. Mật khẩu và khóa

- **Mật khẩu**: chuẩn hóa Unicode **NFC** trước khi dùng (gõ tiếng Việt bằng Unikey/bộ gõ Windows có thể ra NFC hoặc
  NFD cho cùng chữ; hai máy phải ra cùng khóa). Không cắt khoảng trắng. Tối thiểu **8 ký tự** (đếm theo ký tự Unicode
  sau NFC); giao diện khuyên cụm từ ≥ 12 ký tự. Rỗng/ngắn hơn → từ chối khi tạo khóa để ghi gói; khi mở gói thì
  không kiểm độ dài (chỉ sai mật khẩu).
- **KDF**: Argon2id phiên bản 0x13 (crate `argon2` 0.5), ra 32 byte = khóa gốc. Tham số khi ghi:
  `m = 65536 KiB (64 MiB), t = 3, p = 4` (RFC 9106 mục 4, lựa chọn thứ hai). Tham số ghi trong đầu mỗi blob (mục 3) nên
  đổi được về sau mà không đổi định dạng. Khi đọc chỉ nhận `8192 ≤ m ≤ 262144` KiB (≤ 256 MiB), `1 ≤ t ≤ 6`,
  `1 ≤ p ≤ 8`, và `m ≥ 8·p`; ngoài khoảng → "gói hỏng", **kiểm trước khi chạy Argon2**. Trần này là ngân sách chấp nhận
  được cho một lần mở (tối đa ~256 MiB RAM, vài giây), không phải "chặn hết": gói độc vẫn ép được đúng ngân sách đó.
  Bộ nhớ Argon2 cấp bằng `try_reserve` rồi đưa vào `hash_password_into_with_memory` để hết RAM thành lỗi, không
  abort tiến trình. Mỗi tiến trình chạy **một** phép Argon2 một lúc (mutex), agent không mở song song nhiều gói.
- **Salt** (16 byte) = 16 byte đầu của `blake3::derive_key("transfer-os package salt v1", package_id viết thường)`.
  Salt không bí mật; chỉ cần khác nhau giữa các gói, mà `package_id` là 128 bit ngẫu nhiên. Suy salt từ mã gói (thay
  vì sinh ngẫu nhiên rồi cất) để lần chạy lại — `export` tiếp gói dở, `send --resume` — ra cùng khóa và cùng blob mà
  không phải đọc lại gì từ đích (`PackageSink` không có `get`). Đổi mật khẩu khi chạy lại = khóa khác = mọi khối gửi
  lại (đúng, chỉ chậm). **Làn C (bắt buộc, trước khi xuất gói mã hóa):** `new_package_id` (`tos-cli/src/lib.rs`)
  đổi sang 16 byte từ `getrandom` (nguồn ngẫu nhiên mật mã của hệ điều hành), in hex 32 ký tự. Mã hiện tại băm thời
  gian và pid bằng SipHash với khóa `RandomState` (lấy từ OS một lần mỗi luồng rồi chỉ tăng dần): không phải nguồn
  ngẫu nhiên mật mã, mà salt chỉ an toàn khi mã gói thật sự ngẫu nhiên. Agent (`tos-agent`) sinh mã gói cũng theo
  quy tắc này.
- **Khóa con** từ khóa gốc `K` bằng `blake3::derive_key(ngữ cảnh, K)`:
  - `k_enc` — ngữ cảnh `"transfer-os package blob key v1"`: khóa BLAKE3 keyed để suy khóa AES riêng mỗi blob (mục 4).
  - `k_siv` — `"transfer-os package siv key v1"`: khóa BLAKE3 keyed để tính SIV từ nội dung blob (mục 4).
  - `check` — `"transfer-os package key check v1"`: 32 byte ghi trong đầu blob, so bằng `blake3::Hash` (so thời gian
    hằng). `check` lệch nghĩa là **"mật khẩu sai hoặc thông tin khóa trong gói hỏng"** — không phân biệt được hai
    trường hợp này (kẻ sửa salt/tham số/`check` cũng làm lệch); thông báo nói đúng như vậy (mục 7).
- Khóa gốc, khóa con, mật khẩu nằm trong `zeroize::Zeroizing` (xóa khi drop); chuỗi mật khẩu đầu vào và bản NFC tạm
  cũng được xóa (`Password::new` nhận `String`, chuẩn hóa vào bộ đệm `Zeroizing`, rồi `zeroize` chuỗi gốc).
  `PackageKey` ghi kèm `package_id` (viết thường) nó được suy cho. `Debug` của kiểu mật khẩu/khóa in `"<ẩn>"`. Không ghi mật khẩu, khóa, salt suy từ mật khẩu hay `check` ra log, thông báo, report, journal, khung IPC
  bị log (bổ sung danh sách cấm của ADR 0008 / `AGENTS.md`).

### 3. Định dạng blob mã hóa

Mỗi blob mã hóa (khối và `manifest.json`) là:

| Vị trí | Cỡ | Nội dung |
|---|---|---|
| 0 | 8 | magic `TOSENC01` (ASCII; `01` = phiên bản định dạng) |
| 8 | 4 | Argon2 `m` (KiB, u32 LE) |
| 12 | 4 | Argon2 `t` (u32 LE) |
| 16 | 4 | Argon2 `p` (u32 LE) |
| 20 | 16 | salt |
| 36 | 32 | `check` |
| 68 | 8 | cỡ dữ liệu gốc trước nén (u64 LE): `raw_size` của khối; 0 cho manifest |
| 76 | 32 | SIV (mục 4) |
| 108 | … | bản mã AES-256-GCM (khóa riêng của blob, nonce 96 bit toàn 0), nối thẻ 16 byte |

- **AAD** = 108 byte đầu ‖ độ dài tên blob (u32 LE) ‖ tên blob (UTF-8, ví dụ `chunks/000003.zst`) ‖ (chỉ với manifest)
  `blake3(index.json đã lưu)` 32 byte. Gắn tên blob để không tráo được khối n vào chỗ khối m; gắn băm index để index rõ (mục 5) không sửa được.
- Khối: bản rõ = khung zstd như cũ (ADR 0006). Nén **trước**, mã hóa sau (bản mã không nén được). Rò rỉ tỉ lệ nén
  không đáng kể với dữ liệu nằm yên trên đĩa (không có kẻ tấn công chèn bản rõ rồi đo, như CRIME).
- **`ChunkInfo::blake3` và `stored_size` là của blob đã lưu, tức blob mã hóa** — đúng chữ ADR 0006 ("băm blob đã
  nén" nghĩa là blob trên đĩa). Đường truyền tiếp tục kiểm băm/cỡ, `has`, `received.jsonl` mà không cần khóa.
  `PackageIndex` và schema không đổi.
- Không có header chung riêng (không có blob mới): mỗi blob tự mang tham số, nên `is_valid_blob_name` không đổi và
  đường truyền không cần biết gói có mã hóa hay không. 108 byte đầu mỗi khối 64 MB là không đáng kể.
- Mọi blob mã hóa của một gói phải có **cùng** tham số, salt, `check`; khác → "gói hỏng".

### 4. Mã hóa tất định để tiếp tục khi đứt: khóa riêng mỗi blob từ SIV 256 bit

Nonce ngẫu nhiên làm mỗi lần chạy ra blob khác → mất tiếp tục. Nonce đếm theo số khối thì nguy hiểm: chạy lại sau khi
file nguồn đổi, khối n có bản rõ khác nhưng **cùng khóa, cùng nonce** — GCM lộ XOR hai bản rõ và cho giả thẻ. Nonce
96 bit suy từ nội dung dưới **một** khóa cho cả gói cũng không đủ: số bản rõ khác nhau mã hóa bằng cùng khóa qua nhiều
lần chạy lại không bị chặn trên, và va chạm 96 bit vẫn là lặp nonce GCM.

Chọn:

1. `siv = blake3::keyed_hash(k_siv, header[0..76] ‖ len(tên) u32 LE ‖ tên blob ‖ (manifest: blake3(index)) ‖ bản rõ)`
   — 32 byte, tức mọi thứ trong AAD trừ chính trường SIV, cộng bản rõ.
2. `k_blob = blake3::keyed_hash(k_enc, siv)` — khóa AES-256 **riêng của blob này**.
3. AES-256-GCM với `k_blob`, nonce 96 bit toàn 0, AAD như mục 3.

Tính chất:

- Cùng (tên, bản rõ, tham số, khóa) → cùng `siv` → cùng blob → `has` bỏ qua khi chạy lại.
- Mỗi khóa AES chỉ mã hóa đúng một bản rõ: cặp (khóa, nonce) chỉ lặp khi hai blob khác nhau ra cùng `k_blob` 256
  bit (va chạm của BLAKE3 keyed, xác suất ≈ N²/2²⁵⁷ với N blob dưới cùng khóa gốc). Giả định: BLAKE3 keyed là PRF,
  AES-256 là PRP; độ chống giả mạo mỗi blob theo thẻ GCM 128 bit. **Ngân sách**: tối đa 2³² blob cho mỗi cặp (mật khẩu,
  mã gói) qua mọi lần chạy lại — vượt xa thực tế (≤ 10⁶ khối mỗi lần chạy, vài lần chạy lại), khi đó xác suất va chạm
  khóa < 2⁻¹⁹⁰. Không cần đếm ở mã; ghi để người sửa sau không dùng dựng này cho việc mã hóa không giới hạn.
- Chỉ lộ "hai blob cùng tên có cùng nội dung hay không" — điều đường truyền vốn đã thấy qua băm.
- Bên đọc lấy `siv` từ header, suy `k_blob`, giải mã + kiểm thẻ; không tính lại `siv` (sửa `siv` → khóa khác → thẻ sai).
- Đây **không** phải AES-GCM-SIV (RFC 8452). Phương án đó (crate `aes-gcm-siv`) cũng đạt yêu cầu; chọn dựng trên vì
  KE-HOACH đã chốt AES-256-GCM, crate `aes-gcm` phổ biến và đã được kiểm toán, chi phí thêm chỉ là hai lần BLAKE3 và
  một lần mở rộng khóa AES mỗi blob 64 MB.

### 5. `index.json` để rõ nhưng được xác thực

- **`index.json` không mã hóa.** Đường truyền (`FileSink::verify` khi nhận qua mạng, chờ đồng bộ ở P6-3) cần danh sách
  khối và băm để biết gói đủ mà **không có mật khẩu**. Index chỉ chứa mã gói, số khối, băm/cỡ khối, và đoạn
  (`ItemId`, tên luồng ADS/luồng cài đặt, vị trí, độ dài) — **không** có đường dẫn, tên file, tên user hay nội dung.
  Chấp nhận lộ: số mục, cỡ từng luồng, tên luồng ADS (`Zone.Identifier`…) và tên luồng cài đặt (do collector đặt,
  không chứa dữ liệu người dùng — làn W giữ quy tắc này: tên luồng cài đặt không được chứa tên file/SSID/tài khoản).
- **Xác thực**: AAD của manifest gắn `blake3(index.json)`. Sửa index (đổi đoạn để ghép file từ khối thật theo thứ tự
  khác) → giải mã manifest thất bại. Khối được xác thực qua băm trong index + thẻ GCM của chính nó.
- `manifest.json` (mã hóa) vẫn ghi **sau cùng** (ADR 0006: có manifest = gói đủ trên ổ rời).

### 6. API `tos-package` (làn M, không đổi `tos-model`)

Đặt trong module mới `crypt.rs`; tên dưới đây là đề xuất, người cài được đổi tên nếu giữ ngữ nghĩa:

- `Password::new(String) -> Result<Password, PasswordError>` (NFC, ≥ 8 ký tự; `PasswordError::TooShort`);
  `Password::for_unlock(String)` (NFC, không kiểm độ dài). Không `Clone`, không `Display`, `Debug` ẩn.
- `PackageKey::derive(&Password, package_id) -> Result<PackageKey, …>` (tham số mặc định, dùng khi ghi). Chạy Argon2
  một lần (~0,2–0,5 s), bên gọi giữ khóa cho cả lần ghi. Khóa nhớ `package_id` nó được suy cho.
- `encryption(source) -> Result<Encryption, ModelError>`: đọc **chỉ** `manifest.json` và trả `Plain` hoặc
  `Encrypted { params }` (không cần mật khẩu; chỉ để giao diện biết có phải hỏi mật khẩu không — **không** phải căn cứ
  an ninh, vì gói có thể bị tráo giữa lúc hỏi và lúc mở).
- `unlock(source, &Password) -> Result<PackageKey, UnlockError>` với `UnlockError::{NotEncrypted, WrongPassword,
  Corrupt(String), Io(io::Error)}`. Thứ tự: đọc `index.json` → lấy `package_id`, kiểm hợp lệ → đọc header manifest:
  magic, tham số trong giới hạn, **salt bằng salt suy từ `package_id` của index** (lệch → `Corrupt`, chưa chạy
  Argon2) → Argon2 → so `check` (lệch → `WrongPassword`, nghĩa "mật khẩu sai hoặc thông tin khóa hỏng") → giải mã
  manifest với AAD gắn băm index (thẻ sai → `Corrupt`) → `validate(manifest, index)` → trả khóa. Thành công nghĩa là
  manifest và index đã được xác thực và hợp lệ.
- `write_package_encrypted(manifest, open, sink, &PackageKey)` bên cạnh `write_package` (không đổi chữ ký cũ).
  **Từ chối** khi `key.package_id ≠ manifest.package_id` (không phân biệt hoa thường).
- Đọc: `PackageReader::open(source)` giữ nguyên chữ ký và **chỉ mở gói rõ** (gói mã hóa → `InvalidPackage("gói đã mã
  hóa, cần mật khẩu")`). `PackageReader::open_encrypted(source, &PackageKey)` **chỉ mở gói mã hóa**: gặp gói rõ →
  `InvalidPackage("gói không mã hóa")`, không bao giờ âm thầm hạ cấp. Kiểm lại salt theo `package_id` và
  `key.package_id` khớp manifest. Bên gọi muốn nhận cả hai loại phải tự rẽ nhánh theo lựa chọn rõ của người dùng.
  **Trộn** (manifest rõ mà có khối mã hóa, hoặc ngược lại, hoặc khác salt/tham số/`check` giữa các blob) →
  `InvalidPackage`.
- `check_complete(source, package_id) -> Result<Completeness, ModelError>` (không cần khóa) cho đường truyền:
  - **Gói rõ** → làm đúng như `FileSink::verify` hiện nay: `PackageReader::open` (đọc manifest + index, `validate`),
    manifest đúng `package_id`, mọi khối index nhắc tới có mặt đúng cỡ/băm. Trả `Completeness::Verified`. Hợp đồng
    `done` của ADR 0011 mục 2 với gói rõ **không yếu đi**.
  - **Gói mã hóa** → index đọc được và qua phần index của `validate` (mã khối, cỡ, băm hex, đoạn nằm trong khối),
    `index.package_id` khớp `package_id` (tên thư mục), mọi khối có mặt đúng cỡ/băm và có header `TOSENC01` có
    **magic, tham số, salt, `check`** giống header manifest (không so `raw_len`, SIV: chúng khác nhau giữa các blob;
    `raw_len` của khối phải bằng `raw_size` của index, của manifest bằng 0), manifest có header hợp lệ với salt suy
    từ `package_id`. Trả `Completeness::ReceivedUnverified`:
    **đủ blob, chưa xác thực**. Cả hai nhánh **băm lại byte thật** của từng khối đọc qua `source` (không tin
    `received.jsonl`/`has`, vốn chỉ so băm ghi trong nhật ký và cỡ file): sửa một byte giữ nguyên cỡ phải bị bắt. Với gói mã hóa, `done` của ADR 0011 chỉ có nghĩa này; máy đích chỉ phát
    `PackageReady` (và mở màn Chọn) **sau** `unlock` thành công.
- `is_encrypted_blob(data) -> bool` (magic) để làn C biết thư mục gói dở đang ở chế độ nào (mục 7).
- `blob_raw_len(name, data) -> u64`: cỡ gốc cho tiến độ, đọc từ header `TOSENC01` hoặc từ khung zstd. `raw_len_of`
  của `tos-transport` gọi hàm này.
- Thứ tự kiểm khi đọc một khối: cỡ + băm theo index → header (magic, tham số, salt, `check` giống manifest; không so `raw_len`, SIV) → giải mã
  GCM (thẻ sai → `InvalidPackage("khối n sai thẻ xác thực")`) → giải nén giới hạn `raw_size` như cũ → header `raw_len`
  phải bằng `raw_size` của index.
- Thư viện mới (ghi rõ trong PR vì sửa `Cargo.toml`/`Cargo.lock`): `aes-gcm` 0.10 (feature `zeroize`, không cần
  `getrandom`), `argon2` 0.5 (feature `zeroize`), `zeroize`, `unicode-normalization`. Đều thuần Rust, không `unsafe`
  trong mã của ta.

### 7. Giao diện và đường gọi (làn C, U; IPC theo thứ tự hợp đồng)

- **CLI** (`tos-cli`): `export --to <thư mục>` hỏi mật khẩu hai lần, không hiện chữ (crate `rpassword`); không bao giờ
  nhận mật khẩu qua đối số dòng lệnh (lộ trong danh sách tiến trình và lịch sử shell). Chạy không người (P6-5):
  `--password-file <file>` (bỏ đúng một `\n`/`\r\n` cuối) hoặc biến môi trường `TOS_PACKAGE_PASSWORD`; file cấu hình IT
  chỉ trỏ tới file mật khẩu, không chứa mật khẩu. Đọc `TOS_PACKAGE_PASSWORD` xong phải `std::env::remove_var` **ngay**,
  trước khi sinh bất kỳ tiến trình con nào (winget, các bước ứng dụng của P4-6/P5-4…), để mật khẩu không truyền sang
  môi trường tiến trình con. Ưu tiên `--password-file` với file có DACL chỉ cho người chạy; tài liệu IT (P6-7) ghi rõ
  điều này và cách đặt DACL. `import --from` tự gọi `encryption`, hỏi mật khẩu nếu cần, tối đa 3
  lần sai. `--no-encrypt` để tắt (và hiện cảnh báo ADR 0008 mục 5). `import` mở bằng `open_encrypted` khi có mật khẩu,
  bằng `open` khi người dùng đã chọn nhập gói không mã hóa (máy hỏi rõ "Gói này KHÔNG mã hóa, vẫn nhập?").
- **Tiếp tục gói dở và blob thừa** (`export`): chỉ tiếp gói dở khi **cùng chế độ** — khối đã có trong thư mục được
  kiểm bằng `is_encrypted_blob`; khác chế độ (rõ ↔ mã hóa) thì không dùng lại thư mục đó mà tạo `package_id` mới và báo
  người dùng xóa thư mục cũ. Khối thừa của lần trước (dữ liệu nhỏ đi; có thể là bản rõ hoặc mã bằng mật khẩu cũ) được
  dọn **trước khi** manifest được ghi: trait `PackageSink` thêm phương thức mặc định
  `fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> { Ok(()) }`; writer (cả `write_package` lẫn
  `write_package_encrypted`) gọi nó **sau** `put(index.json)` và **trước** `put(manifest.json)`; lỗi `prune` = lỗi ghi
  gói (chưa có manifest, chạy lại sẽ tiếp). `FileSink::prune` (làn T) chỉ xóa `chunks/*.zst` **không được index tham
  chiếu** và mọi `*.tmp`, rồi bỏ dòng tương ứng khỏi `received.jsonl`; **không bao giờ** xóa `manifest.json`,
  `index.json`, `received.jsonl`, `tos-export.log` hay file ngoài thư mục gói. `NetSink` giữ mặc định (không làm gì).
- **IPC** (`tos-ipc`, đổi hợp đồng): `ExportTo { dir, password: Option<Secret> }` (None = không mã hóa, GUI chỉ gửi
  None khi người dùng đã chọn rõ), `ImportFrom { dir, password: Option<Secret> }`; thêm `ErrorCode::PasswordRequired`
  và `ErrorCode::WrongPassword` để GUI hỏi lại. `Event::PackageReady` thêm `encrypted: bool`. `Secret` là kiểu mới
  trong `tos-ipc`: serde trong suốt (chuỗi JSON), `Debug` in `"<ẩn>"`, giữ chuỗi trong `Zeroizing` — theo cách ADR 0008
  dùng kiểu lá tự che, nên `{:?}` của `Request` bao ngoài cũng không lộ. Test: `format!("{:?}")` của `Request::ExportTo`
  và của khung IPC chứa nó không có mật khẩu giả. Khung IPC mang mật khẩu thuộc danh sách không được log (ADR 0008). Mật khẩu trong GUI (chuỗi JS) không xóa được khỏi bộ nhớ: chấp nhận, GUI
  không lưu nó vào state lâu hơn một lần gọi. **Phần này đổi `tos-ipc`/schema nên gộp sau PR hợp đồng của ADR 0013 và
  0014, trước 0016.**
- **Cảnh báo ADR 0008 mục 5** được thay bằng: (a) gói mã hóa → không cảnh báo "chưa mã hóa"; hiện một lần lúc đặt mật
  khẩu: "Không có cách lấy lại mật khẩu. Quên mật khẩu = không mở được gói."; (b) gói không mã hóa (chọn tắt, hoặc nhận
  qua mạng) → cảnh báo cũ giữ nguyên. Máy đích hiện rõ "Gói đã mã hóa" / "Gói KHÔNG mã hóa" ở màn nhập (mục 1: mã hóa
  không xác thực người tạo gói).
- `WrongPassword`: thông báo "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng." — không nói gì thêm; không giới hạn số lần ở thư viện (kẻ có ổ
  vẫn thử offline được, chỉ Argon2 làm chậm).

## Ảnh hưởng

| Làn | Việc |
|---|---|
| M (`tos-package`) | P6-2a: `crypt.rs`, writer/reader mã hóa, `check_complete`, `blob_raw_len`, `PackageSink::prune` mặc định + writer gọi trước manifest, test (mục Kiểm tra). Không đổi `tos-model`, schema. Không phải chờ thứ tự hợp đồng; rebase khi `Cargo.lock` xung đột. |
| T (`tos-transport`) | `raw_len_of` gọi `blob_raw_len`; `FileSink::verify` dùng `check_complete` (gói rõ giữ nguyên mức kiểm, băm byte thật); `FileSink::prune` (ghi đè phương thức mặc định của trait); chờ đồng bộ P6-3 dùng index như cũ (index vẫn rõ). Sau P6-2a và sau P6-3. |
| M (`tos-ipc`, schema) | P6-2b: các trường/mã lỗi mục 7, sau PR hợp đồng của 0013, 0014. |
| C (`tos-cli`, `tos-agent`) | P6-2c: hỏi/đọc mật khẩu, `--no-encrypt`, `--password-file`, `TOS_PACKAGE_PASSWORD`; agent nối IPC. Sau P6-2b và sau khi C-4 (#69) gộp. |
| U (`apps/gui`) | P6-2d: ô mật khẩu (hai lần) ở màn xuất, hỏi mật khẩu khi nhập, nhãn mã hóa, chuỗi `vi.json`. Sau P6-2b. |

### Tương thích

- Gói cũ (không mã hóa) đọc như trước. Gói mã hóa đưa cho bản cũ: manifest không phải JSON → "manifest.json hỏng: sai
  cú pháp JSON" (không đoán sai nội dung). Chưa phát hành bản nào nên không cần đường chuyển đổi.
- `SCHEMA_VERSION`, `PackageIndex`, schema, `is_valid_blob_name`, `PackageSource` không đổi. `PackageSink` chỉ thêm
  `prune` có thân mặc định: mọi implementation cũ vẫn biên dịch.

## Kiểm tra (tiêu chí xong của P6-2a)

Mật khẩu test là chuỗi giả rõ ràng (`test-password`), sinh tạm; test dùng tham số Argon2 nhỏ nhất cho phép
(`m = 8192, t = 1, p = 1`) qua hàm chỉ có trong `cfg(test)` để chạy nhanh, cộng một test với tham số mặc định.

1. Ghi rồi đọc gói mã hóa (file nhiều khối, ADS, cài đặt có luồng) ra đúng dữ liệu.
2. Sai mật khẩu → `WrongPassword`; `open` trên gói mã hóa → lỗi "cần mật khẩu"; `open_encrypted` trên gói rõ → lỗi
   "gói không mã hóa" (tráo gói rõ vào sau khi đã `unlock` không được chấp nhận).
3. Sửa một byte ở từng trường header (magic, tham số, salt, `check`, `raw_len`, SIV), bản mã, thẻ — của khối và của
   manifest; sửa một byte `index.json` (đoạn vẫn hợp lệ theo `validate`) → mở thất bại, không panic, không trả dữ
   liệu sai. Kiểm **loại lỗi** từng ca: salt sai → `Corrupt` (không chạy Argon2); `check` sai → `WrongPassword`;
   `check` đúng mà thẻ manifest/băm index sai → `Corrupt`.
4. Tráo khối n và m (sửa luôn index cho khớp băm) → thất bại nhờ AAD/manifest. Tráo blob giữa hai gói cùng mật khẩu →
   thất bại (salt/khóa khác).
5. Gói trộn rõ/mã hóa, khác salt/tham số/`check` giữa các blob → `InvalidPackage`.
6. Tham số ngoài giới hạn (`m` = 4 GiB, `t` = 1000, `p` = 0) → lỗi **trước** khi chạy Argon2 (test đo < 1 s). Một test
   ở biên trên cho phép (`m` = 262144, `t` = 6, `p` = 8) chạy xong, đánh `#[ignore]` nếu quá 10 s trên CI.
7. Tất định: ghi hai lần cùng dữ liệu, cùng mật khẩu → blob giống hệt; sink giả đếm `put` lần hai = 0 khối (chỉ index,
   manifest). Sửa nội dung một file **giữ nguyên cỡ** → chỉ khối chứa nó khác (và SIV khác). Thêm/bớt byte → chỉ đòi
   đọc lại đúng và mọi khối có bản rõ khác thì có SIV khác (không đòi chỉ một khối đổi: writer cắt dòng byte nối).
8. Mật khẩu NFC và NFD cùng chữ ("Mật khẩu-thử") ra cùng khóa; mật khẩu 7 ký tự bị từ chối khi ghi.
9. `format!("{:?}")` của `Password`, `PackageKey`, `UnlockError` không chứa mật khẩu hay byte khóa.
10. Khóa suy cho mã gói A đưa vào writer với manifest mã gói B → bị từ chối.
11. `check_complete`: gói rõ — giữ nguyên các ca của `FileSink::verify` hiện tại (manifest `{}`, đường dẫn cấm, sai mã
    gói → lỗi); gói mã hóa không khóa → `ReceivedUnverified`; phát hiện thiếu khối, khối sai băm, manifest thiếu, header
    khối khác header manifest (magic/tham số/salt/`check`), `index.package_id` khác tên thư mục; gói mã hóa hợp lệ
    (manifest `raw_len` 0, khối `raw_len` ≠ 0, SIV khác nhau) **không** bị từ chối; sửa một byte khối giữ nguyên cỡ và
    giữ nguyên `received.jsonl` → bị bắt.
14. Writer gọi `prune` đúng một lần, sau `index.json` và trước `manifest.json` (sink giả ghi thứ tự); `prune` lỗi →
    không ghi manifest.
12. `blob_raw_len` đúng cho khối rõ và khối mã hóa; `is_encrypted_blob` đúng.
13. Thông báo lỗi không chứa nội dung manifest/payload (ADR 0008).

## Hệ quả

- Gói trên ổ rời/đám mây không lộ bí mật khi mất ổ hay tài khoản đám mây bị lộ, nếu mật khẩu đủ mạnh.
- Thêm 108 byte mỗi blob, một lần Argon2 (64 MiB RAM, < 1 s) mỗi lần ghi/mở; AES-GCM (AES-NI) nhanh hơn zstd nhiều
  lần nên không đổi tốc độ đóng gói đáng kể.
- Quên mật khẩu = mất gói (máy cũ vẫn còn, xuất lại được).
- Lộ cấu trúc (số mục, cỡ luồng) qua index rõ.

## Phương án đã loại

- **Mã hóa cả index**: đường truyền và P6-3 không kiểm được gói đủ khi không có mật khẩu; phải thêm blob danh sách
  khối rõ, tức vẫn lộ gần như cùng thông tin.
- **Salt ngẫu nhiên cất trong blob riêng**: lần chạy lại phải đọc từ đích (`PackageSink` không có `get`) hoặc cất ở
  máy nguồn (máy nguồn chỉ đọc). Suy từ `package_id` cho cùng tính chất.
- **Nonce ngẫu nhiên**: mất tiếp tục khi đứt. **Nonce = số khối**: lặp nonce khi chạy lại với dữ liệu đổi. **Nonce 96 bit
  suy từ nội dung, một khóa cho cả gói** (bản nháp đầu): số bản rõ dưới một khóa không bị chặn qua các lần chạy lại
  (mục 4). **AES-GCM-SIV**: đạt yêu cầu, không chọn vì lý do ở mục 4.
- **Mã hóa ở tầng đường truyền** (bọc `PackageSink`): sink không thấy bản rõ để tính SIV từ `has(name,
  băm)`, và phải đổi băm trong index.
- **Mã hóa journal**: ngoài phạm vi (ADR 0008 mục 6: journal được DACL, xóa khi hết hạn hoàn tác).

## Phản biện

Codex (`codex exec -s read-only`, 2026-12-10) phản biện bản nháp đầu; đã sửa cả 9 ý:

1. Tiếp gói dở rõ bằng chế độ mã hóa để sót khối rõ → mục 7: chỉ tiếp khi cùng chế độ, `prune` blob ngoài index.
2. "Gói rõ mà đưa khóa vẫn mở" cho phép hạ cấp → mục 6: `open` chỉ gói rõ, `open_encrypted` chỉ gói mã hóa.
3. `check_complete` làm yếu `done` với gói rõ → mục 6: gói rõ giữ kiểm đầy đủ; gói mã hóa `ReceivedUnverified`,
   `PackageReady` chỉ sau `unlock`.
4. Nonce 96 bit dưới một khóa không có giới hạn tích lũy → mục 4: khóa AES riêng mỗi blob từ SIV 256 bit.
5. `check` không phân biệt chắc sai mật khẩu với hỏng → mục 2, 6, 7: nói đúng nghĩa, `unlock` xác thực manifest.
6. Trần Argon2 quá rộng → mục 2: trần 256 MiB/t 6/p 8, `try_reserve`, một phép một lúc, test biên trên.
7. Mật khẩu IPC là `String` lộ qua `Debug` → mục 7: kiểu `Secret`, test `Debug` của `Request`.
8. Khóa không gắn mã gói → mục 2, 6: `PackageKey` nhớ `package_id`, writer từ chối lệch; `unlock` kiểm salt theo index.
9. Test tất định khẳng định sai khi đổi cỡ → Kiểm tra mục 7 tách hai ca.

Lần 2 (cùng ngày): **không còn lỗi mức cao**; 5 ý nhỏ đã sửa: (1) mục 4 nêu giả định và ngân sách 2³² blob thay cho
"không giới hạn"; (2) so header giữa các blob chỉ magic/tham số/salt/`check`; (3) `prune` chỉ xóa khối không được tham
chiếu và `*.tmp`; (4) `prune` chạy trước khi ghi manifest (phương thức mặc định của `PackageSink`); (5) `check_complete`
băm byte thật, không tin nhật ký.

Lead chính thêm (điều kiện duyệt): `new_package_id` từ `getrandom` (mục 2); `remove_var(TOS_PACKAGE_PASSWORD)` trước khi
sinh tiến trình con, ưu tiên `--password-file` có DACL (mục 7).
