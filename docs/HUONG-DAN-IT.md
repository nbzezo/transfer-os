# Hướng dẫn IT: `tos-cli` (P6-7)

Tài liệu dùng cho IT chạy chuyển máy bằng dòng lệnh hoặc script (Intune, GPO, file `.bat`). Lý do thiết kế nằm ở ADR
0017 (CLI cho IT), ADR 0015 (mã hóa gói) và ADR 0016 (gói tăng dần); mỗi mục dưới đây ghi nguồn. Mọi lệnh, cờ và mã
thoát ở đây khớp `crates/tos-cli`. Bảng mã thoát (mục 7) có test giữ khớp với mã (`crates/tos-cli/tests/docs_exit_codes.rs`).

## 1. Tổng quan

- `tos-cli.exe` nằm cạnh `tos.exe` trong thư mục Transfer OS (bản USB: xem `docs/PHAT-HANH.md`). Chạy bằng quyền
  admin; thiếu quyền → mã 3.
- Máy cũ chỉ được đọc. Nhật ký:
  - máy mới: `%ProgramData%\TransferOS\logs\tos.log` (`tos-cli`) và `agent.log` (phần xử lý nền của giao diện,
    `agent.1.log`, `agent.2.log` là bản cũ hơn; tối đa 3 file × 10 MiB). Thư mục `logs` chỉ quản trị viên (và SYSTEM)
    đọc được; đọc `agent.log` được cả khi giao diện đang chạy;
  - `export`: `tos-export.log` trong thư mục gói trên ổ rời;
  - `scan`, `send`: chỉ in ra màn hình.
  - **Máy cũ không giữ nhật ký trên đĩa**: khi giao diện chạy ở vai máy cũ, nhật ký của phần xử lý nền chỉ nằm trong
    bộ nhớ và mất khi đóng app (ADR 0018 mục 8).
  - Nhật ký không có mật khẩu, không có đường dẫn trong hồ sơ người dùng. Mức chi tiết cố định; biến `RUST_LOG`
    **không** có tác dụng. Cần chẩn đoán thì thêm `--log-debug` vào lệnh `tos-cli` (chi tiết hơn cho phần của Transfer
    OS; thư viện ngoài vẫn chỉ ghi cảnh báo).
- Cài đặt của từng user (ví dụ biến môi trường của user) **không** được áp bằng `tos-cli`, vì `tos-cli` không có phiên
  của user trên máy mới. Các mục đó thành "Việc cần làm tay", in cuối lệnh và ghi trong báo cáo. File cấu hình trong hồ
  sơ (`.ssh`, `.gitconfig`…) vẫn được chép.

| Lệnh | Máy | Việc |
|---|---|---|
| `scan` | cũ | liệt kê user, thư mục và dung lượng sẽ chuyển; không ghi gì |
| `export` | cũ | đóng gói vào thư mục trên ổ rời |
| `send` | cũ | gửi qua mạng LAN hay cáp tới máy mới đang chạy `receive` |
| `import` | mới | chép gói từ ổ rời vào máy |
| `receive` | mới | chờ máy cũ gửi qua mạng rồi chép vào máy |
| `rollback` | mới | hoàn tác lần chuyển gần nhất chưa được giữ |
| `accept` | mới | giữ kết quả lần chuyển gần nhất (không hoàn tác được nữa) |
| `report` | mới | xem báo cáo lần chuyển (mặc định: gần nhất) |
| `run` | cả hai | chạy `export`/`send`/`import`/`receive` theo file cấu hình (mục 4) |

`tos-cli <lệnh> --help` in đủ cờ của từng lệnh.

## 2. Lệnh con và cờ

Nguồn: `crates/tos-cli/src/main.rs` (`enum Cmd`).

```
tos-cli scan    [--user <tên>]...
tos-cli export  --to <thư mục> [--user <tên>]... [--password-file <file> | --no-encrypt]
                [--presync | --base <thư mục gói nền>]
tos-cli send    --to <ip:cổng hoặc tên máy> [--user <tên>]... [--retry-minutes <phút>] [--resume <mã gói>]
                [--password-file <file> | --no-encrypt] [--presync | --base <mã gói nền>]
tos-cli import  --from <thư mục> [--package <mã gói>] [--map <user cũ>=<user mới>]...
                [--on-conflict keep-both|overwrite|skip] [--yes] [--password-file <file>]
tos-cli receive [--port <cổng>] [--map <user cũ>=<user mới>]... [--on-conflict keep-both|overwrite|skip] [--yes]
                [--password-file <file>]
tos-cli rollback [--yes]
tos-cli accept
tos-cli report  [--package <mã gói>]
tos-cli run     --config <file.toml> [--role source|target] [--non-interactive] [--dry-run]
                [--summary-json <file>] [--presync | --base <mã gói>]
```

- `--user`: lặp lại được; bỏ trống là mọi user.
- `--retry-minutes`: mặc định 10; mất kết nối thì thử nối lại trong chừng ấy phút.
- `--resume <mã gói>`: gửi tiếp gói của lần trước (mã gói in ra khi bắt đầu gửi).
- `--port`: mặc định 47820.
- `--map`: user không ghi thì sang tài khoản cùng tên trên máy mới. Hai user cũ vào cùng một tài khoản mới → mã 4.
- `--on-conflict`: máy mới đã có file cùng tên thì giữ cả hai (mặc định), ghi đè (bản cũ được lưu để hoàn tác), hoặc bỏ
  qua.
- `--yes`: không hỏi lại trước khi chép. **Mã ghép đôi qua mạng vẫn phải có người so 6 số ở hai máy.**
- `--presync` và `--base` không dùng cùng nhau (mã 2). Xem mục 6.
- `--log-debug`: dùng được với mọi lệnh. Nhật ký chi tiết hơn (mức debug) cho phần của Transfer OS để chẩn đoán; thư
  viện ngoài vẫn chỉ ghi cảnh báo. `RUST_LOG` không có tác dụng.

Ví dụ:

```bat
tos-cli export --to E:\TransferOS --password-file C:\IT\mat-khau-goi.txt
tos-cli import --from E:\TransferOS --map an=an.nguyen --on-conflict skip --password-file C:\IT\mat-khau-goi.txt
tos-cli send --to 192.168.1.20:47820 --password-file C:\IT\mat-khau-goi.txt
tos-cli receive --password-file C:\IT\mat-khau-goi.txt
```

## 3. Mật khẩu gói

Nguồn: ADR 0015 mục 7, ADR 0017 mục 5; `crates/tos-cli/src/secret.rs`.

- `export` và `send` **mã hóa mặc định**. `--no-encrypt` (hay `encrypt = false` trong cấu hình) tắt mã hóa và in cảnh
  báo: gói có thể chứa mật khẩu Wi-Fi và token đăng nhập.
- Mật khẩu tối thiểu 8 ký tự. Không có cách lấy lại gói khi quên mật khẩu.
- Nguồn mật khẩu, theo thứ tự:
  1. `--password-file <file>` (hay `password_file` trong `[package]`);
  2. biến môi trường `TOS_PACKAGE_PASSWORD`;
  3. hỏi trên cửa sổ lệnh, không hiện chữ (ghi gói thì hỏi hai lần).
- Mã thoát liên quan:
  - có cả file lẫn biến; file hay biến rỗng; file quá 4096 byte hay không phải UTF-8; khi **ghi** gói, mật khẩu từ
    file hay biến ngắn hơn 8 ký tự; `--no-encrypt` đi cùng file hay biến → **2**;
  - `--password` trên dòng lệnh, có giá trị hay không → **2** (mật khẩu lộ trong danh sách tiến trình và lịch sử lệnh;
    giá trị gõ nhầm không được in ra);
  - không đọc được file mật khẩu; thiếu mật khẩu khi không có ai nhập (chạy không người, không có cửa sổ lệnh); sai
    mật khẩu → **7**. Hỏi bàn phím thì cho tối đa 3 lượt (mở gói: 3 lần sai; ghi gói: 3 lượt nhập hai lần không khớp hay
    quá ngắn), hết lượt → **7**.
- `import`/`receive` gói **không** mã hóa: có người thì hỏi "Gói này KHÔNG mã hóa, vẫn nhập?". Chạy không người, hoặc
  `require_encrypted = true` → mã 9, không hỏi. `receive` gói mã hóa mà thiếu hay sai mật khẩu: gói vẫn nằm trong
  `incoming\` để `import` sau.

### File mật khẩu (nên dùng)

- Định dạng: UTF-8, một dòng. `tos-cli` bỏ BOM và **đúng một** xuống dòng cuối (`\n` hay `\r\n`), không cắt gì khác
  (khoảng trắng đầu và cuối là một phần của mật khẩu).
- Đặt quyền file **chỉ cho tài khoản chạy `tos-cli`**. `tos-cli` không kiểm quyền của file; việc này là của IT.
  Ba lệnh: xóa mọi quyền cấp riêng (`/reset`), bỏ quyền kế thừa, rồi cấp quyền đọc cho đúng một tài khoản; lệnh cuối
  in danh sách quyền để kiểm.

```bat
icacls C:\IT\mat-khau-goi.txt /reset
icacls C:\IT\mat-khau-goi.txt /inheritance:r /grant:r "<miền>\<tài khoản chạy>:(R)"
icacls C:\IT\mat-khau-goi.txt
```

  Danh sách cuối chỉ được còn **đúng một** dòng, của tài khoản chạy; còn dòng khác thì chưa đạt. Chạy bằng Intune hay
  GPO dưới tài khoản máy thì tài khoản chạy là `SYSTEM`: ghi theo SID, `/grant:r "*S-1-5-18:(R)"`. Tài khoản và nhóm
  dựng sẵn luôn ghi theo SID (ví dụ Administrators là `*S-1-5-32-544`), vì tên của chúng bị dịch trên Windows không
  phải tiếng Anh và `icacls` theo tên có thể báo không tìm thấy. Chủ sở hữu file và quản trị viên (chiếm quyền sở hữu)
  vẫn đổi được quyền, nên chỉ để file trên máy trong lúc chuyển, xóa ngay sau đó.
- Không để file mật khẩu trên ổ rời cùng gói.

### Biến `TOS_PACKAGE_PASSWORD`

- `tos-cli` đọc rồi xóa biến khỏi tiến trình của mình ngay đầu chương trình, trước mọi luồng. Nó không xóa được bản
  trong tiến trình cha (script hay cửa sổ lệnh đã đặt biến). Ưu tiên file mật khẩu ở trên.
- Đặt biến trong script triển khai (biến bí mật của công cụ triển khai), không gõ tay trong cửa sổ lệnh.
- **Chưa xác nhận không vào lịch sử lệnh, chờ cổng CP-1 (lượt VM).**

## 4. File cấu hình (`tos-cli run --config`)

Nguồn: ADR 0017 mục 2, 3, 5; `crates/tos-cli/src/config.rs`; mẫu trong `crates/tos-cli/templates/` (bản USB:
`templates\` cạnh exe).

TOML, `version = 1`. Khung:

```toml
version = 1
base = "chung.toml"        # tùy chọn: file nền, một cấp, tương đối với thư mục của file này
role = "target"            # source | target (cờ --role ghi đè)
unattended = true          # chạy không người (mục 5)

[source]                   # máy cũ
mode = "export"            # export | send
to = 'E:\TransferOS'       # export: thư mục; send: "ip:cổng" hoặc tên máy
users = ["an", "binh"]     # bỏ trống = mọi user
# retry_minutes = 10       # chỉ send, tối đa 1440
# resume = "<mã gói>"      # chỉ send

[target]                   # máy mới
mode = "import"            # import | receive
from = 'E:\TransferOS'     # chỉ import
# package = "<mã gói>"     # chỉ import, khi thư mục có nhiều gói
# port = 47820             # chỉ receive
on_conflict = "keep-both"  # keep-both | overwrite | skip
[target.user_map]
an = "an.nguyen"

[package]                  # dùng chung hai máy
encrypt = true             # máy cũ, mặc định true
# password_file = 'C:\IT\mat-khau-goi.txt'   # tương đối thì tính từ thư mục của file ghi khóa này
require_encrypted = true   # máy mới, mặc định false

# [transfer]               # máy cũ (mục 6); máy mới bỏ qua bảng này
# presync = true
# base = "<mã gói>"        # chỉ send
# base_dir = 'E:\TransferOS\<mã gói>'   # chỉ export

[report]
dir = 'C:\IT\bao-cao'      # máy mới: chép report.json, report.html vào <dir>\<mã gói>\
```

- **Khóa lạ ở mọi cấp → lỗi.** `version` khác 1 → lỗi. Khóa không thuộc chế độ đã chọn (ví dụ `retry_minutes` với
  `export`, `port` với `import`) → lỗi, không lặng lẽ bỏ qua.
- **Không ghi mật khẩu trong file cấu hình.** Khóa `password` ở bất kỳ đâu bị từ chối.
- Đường dẫn tương đối trong `to`, `from`, `report.dir` tính theo thư mục làm việc khi chạy lệnh; mẫu nên dùng đường dẫn
  tuyệt đối.
- Lỗi cấu hình: mã 2, tiếng Việt, có tên file, dòng, cột và tên khóa đầy đủ (ví dụ `target.on_conflict`), kèm giá trị
  được phép nếu là kiểu liệt kê. Thông báo **không trích giá trị** đã ghi. Lỗi kiểm sau khi trộn file (thiếu khóa…) không
  có dòng/cột.
- Chưa hỗ trợ (mã 2): `[cloud]` ở máy mới (máy cũ bỏ qua), `[apps]`.

### Mẫu phòng ban: file nền và file chính

`templates\chung.toml` là cấu hình chung của công ty: ổ rời `E:\TransferOS`, chạy không người, mã hóa, đòi gói mã hóa
ở máy mới, chép báo cáo vào `C:\IT\bao-cao-chuyen-may`. Mẫu phòng ban ghi `base = "chung.toml"` rồi chỉ ghi phần khác:

- `ke-toan.toml`: `[target] on_conflict = "skip"` (không ghi đè sổ sách đang dùng);
- `ky-thuat.toml`: `[source] users = ["kythuat"]` và `[target.user_map] kythuat = "kt.nguyen"`.

Một mẫu dùng cho cả hai máy, chọn vai trò bằng `--role`:

```bat
tos-cli run --config templates\ke-toan.toml --role source
tos-cli run --config templates\ke-toan.toml --role target --summary-json C:\IT\ket-qua.json
```

Quy tắc trộn (file chính đè lên file nền):

- chỉ **một cấp**: file nền không được có `base`;
- bảng trộn từng khóa; giá trị khác bảng thay hẳn; mảng (ví dụ `users`) thay hẳn;
- `[target.user_map]` gộp theo tên user;
- `[package]`: mỗi khóa lấy giá trị cuối (file chính thắng); `encrypt = false` đi cùng `password_file` → mã 2;
- **`[transfer]` là một lựa chọn, không trộn từng khóa**: file chính có **bất kỳ** khóa nào của `[transfer]` thì thay
  **cả bảng** của file nền; không có khóa nào thì dùng bảng của file nền. Ví dụ file nền `presync = true`, file chính
  `base = "X"` → gửi tăng dần trên X (không phải "cả hai cùng bật").
- mỗi file được kiểm khóa lạ, khóa mật khẩu, bảng chưa hỗ trợ riêng, để lỗi chỉ đúng file và dòng.

### Bảng `[transfer]` và cờ `run --presync` / `--base`

| Khóa | Dùng với | Nghĩa |
|---|---|---|
| `presync = true` | `send`, `export` | gửi trước (mục 6) |
| `base = "<mã gói>"` | chỉ `send` | gửi tăng dần trên bản gửi trước đang nằm trên máy mới |
| `base_dir = '<thư mục>'` | chỉ `export` | gói tăng dần trên gói nền nằm **ngay trong** `source.to` |

- Khóa dùng sai chế độ (ví dụ `base` với `export`, `base_dir` với `send`) → mã 2. `presync` cùng `base` hay cùng
  `base_dir` → mã 2. `base` không phải mã gói (kể cả chuỗi rỗng), hay trùng `source.resume` → mã 2. `send` có
  `presync`/`base` mà `encrypt = false` → mã 2. Các kiểm này chạy lúc đọc cấu hình, trước khi nối mạng hay quét.
- **Cờ `run --presync` / `--base <mã gói>` thắng cả bảng `[transfer]`** khi có cờ: cờ thay cả bảng, kể cả bỏ
  `base_dir` của file. Không có cờ thì dùng bảng. `run --presync` dùng được với `send` và `export`; `run --base` chỉ với
  `send`. Cờ ở máy mới → mã 2. Mã gói khác nhau theo máy, nên ngày bàn giao thường dùng cờ thay vì sửa file.

## 5. Chạy không người

Nguồn: ADR 0017 mục 1, 4, 6; `crates/tos-cli/src/run.rs`.

- Bật bằng `unattended = true` trong file hoặc cờ `--non-interactive` (cờ chỉ bật, không tắt được giá trị của file).
- Không đọc bàn phím. Câu hỏi có/không nào cũng thành "không", in ra stderr ("Đang chạy tự động nên không ai trả lời câu
  hỏi …"), và lệnh kết thúc **mã 10**.
- File cấu hình là sự đồng ý chép ở máy mới (`import`): lệnh in "Chạy tự động: chép luôn, không hỏi lại (file cấu hình
  đã đồng ý)."
- Không hỏi mật khẩu: phải có file mật khẩu hoặc biến, không thì mã 7.
- `send` hay `receive` chạy không người → **mã 2**: ghép đôi qua mạng cần người so mã 6 số ở hai máy. Dùng ổ rời
  (`export`/`import`) cho chạy không người.

### `--dry-run` (chạy thử, không ghi gì)

- máy cũ `export`: kiểm ổ ghi gói như `export` rồi quét như `scan`; với `base_dir` chỉ kiểm tên và vị trí, không mở gói
  nền. Máy cũ `send`: như `scan`.
- máy mới `import`: đọc gói, ánh xạ user, kiểm tra trước, báo còn lần chuyển dở (mã 4), rồi dừng trước khi tạo journal,
  hỏi, tạo hồ sơ hay chép.
- máy mới `receive` → mã 2 (nhận gói qua mạng là ghi lên máy).

### `--summary-json <file>`

JSON nhỏ, ghi cả khi lệnh lỗi, trừ hai trường hợp: lỗi tham số hay cấu hình (mã 2), và máy cũ `export` lỗi trước khi
có gói đóng xong (không có thư mục gói để ghi vào):

```json
{"version": 1, "exit_code": 0, "role": "target", "mode": "import", "package_id": "…", "items_ok": 120,
 "items_failed": 0, "items_skipped": 3, "manual_tasks": 2, "report_path": "C:\\…\\report.html"}
```

Số đếm và đường dẫn có thể `null`. File không chứa danh sách mục, nội dung báo cáo hay mật khẩu.

- Máy mới: đường dẫn bất kỳ.
- Máy cũ `export`: **chỉ tên file** (chữ, số, `.`, `_`, `-`, đuôi `.json`, không trùng `manifest.json`, `index.json`),
  ghi vào thư mục gói trên ổ rời. Không ghi lên ổ của máy cũ.
- Không dùng với `send` hay `--dry-run` (mã 2).

Ví dụ script đọc mã thoát:

```powershell
& "C:\TransferOS\tos-cli.exe" run --config "C:\TransferOS\templates\ke-toan.toml" --role target `
    --summary-json "C:\IT\ket-qua.json"
switch ($LASTEXITCODE) {
  0       { "Xong" }
  6       { "Xong, có mục lỗi: xem báo cáo" }
  10      { "Cần người: chạy lại có người ngồi máy" }
  default { "Lỗi, mã $LASTEXITCODE" }
}
```

## 6. Gói tăng dần: gửi trước và bàn giao

Nguồn: ADR 0016 mục 4–7, ADR 0017 mục 5 và 7.

Ý tưởng: vài ngày trước hôm bàn giao, gửi **bản gửi trước** (gói đầy đủ, máy mới giữ, chưa áp). Hôm bàn giao chỉ gửi
**gói tăng dần**: phần đã đổi so với bản gửi trước (gói nền). Máy mới áp bản gửi trước cùng phần đổi.

Quy tắc chung:

- **Cùng mật khẩu**: gói tăng dần dùng đúng mật khẩu của bản gửi trước.
- **Một gói nền chỉ cho một gói tăng dần.** Áp gói tăng dần trên gói nền đã áp, hay đã làm nền cho gói tăng dần khác
  → mã 2. Áp gói đầy đủ đã làm nền cho một gói tăng dần đã áp → mã 2 ("áp chồng sẽ trộn lẫn"). Muốn áp lại thì
  `tos-cli rollback` lần áp đó trước.
- File đã sửa mà giữ nguyên dung lượng và ngày sửa bị coi là chưa đổi.

### Qua mạng

```bat
rem Vài ngày trước:
tos-cli send --to 192.168.1.20:47820 --presync --password-file C:\IT\mat-khau-goi.txt
rem Hôm bàn giao (mã gói in ra ở lần gửi trước):
tos-cli send --to 192.168.1.20:47820 --base <mã gói> --password-file C:\IT\mat-khau-goi.txt
```

- Cả hai **bắt buộc mã hóa**: đi cùng `--no-encrypt` → mã 2.
- Máy mới chạy `receive` như thường. Bản gửi trước được giữ trong `incoming\`, không áp (mã 0). Muốn áp bản gửi trước
  (máy cũ hỏng, không còn hôm bàn giao): `tos-cli import --from "<incoming>\<mã gói>"`.
- Gói nền không có trong danh sách máy mới cho dùng → mã 9, không gửi gì.
- Gói nền không dùng được (khác mật khẩu, không phải bản gửi trước), hay máy mới từ chối gói nền về sau → in một câu
  cảnh báo, **gửi bản đầy đủ**, mã 0.
- Máy mới báo gói nền **đã áp** → mã 2, không gửi bản đầy đủ thay.
- Máy mới đang giữ gói cùng mã làm gói nền (gửi tiếp bằng `--resume` một bản gửi trước) → mã 4; muốn gửi gói mới thì
  chạy lại không kèm `--resume`.

### Qua ổ rời

```bat
rem Vài ngày trước:
tos-cli export --to E:\TransferOS --presync --password-file C:\IT\mat-khau-goi.txt
rem Hôm bàn giao: gói nền là thư mục <mã gói> nằm ngay trong --to
tos-cli export --to E:\TransferOS --base E:\TransferOS\<mã gói> --password-file C:\IT\mat-khau-goi.txt
rem Máy mới:
tos-cli import --from E:\TransferOS\<mã gói bàn giao> --password-file C:\IT\mat-khau-goi.txt
```

- `export --presync` không bắt buộc mã hóa ở ổ rời.
- `export --base`: thư mục gói nền phải nằm **ngay trong** `--to` và mang tên là mã gói → không thì mã 2 (chép gói nền
  vào cùng thư mục đích). Màn hình in số byte phải ghi và số byte mượn của gói nền. Gói nền không bao giờ bị ghi hay
  dọn.
- Mã hóa theo gói nền: gói nền rõ mà lần này mã hóa → mã 2; gói nền mã hóa mà `--no-encrypt` hay sai mật khẩu → mã 7;
  gói nền chưa ghi xong, hỏng, là gói tăng dần hay thiếu khối → mã 9.
- `import --from` tìm gói nền **cạnh gói tăng dần** (`<thư mục cha>\<mã gói nền>`); dòng lệnh không có cờ chọn chỗ
  khác (giao diện thì cho chọn thư mục). Thiếu gói nền, gói nền khác hay hỏng, hay mật khẩu đúng với gói tăng dần mà
  không mở được gói nền → mã 9.
- **Nhập lại một gói ổ rời đã áp (hay đã hoàn tác) vẫn áp lại**, có chủ ý: người chạy lệnh chọn áp lại. Qua mạng thì
  khác: gói đã áp không được nhận đè hay mở lại.
- Gói cùng mã đã nhận qua mạng trên máy này → mã 2, kèm lệnh `import --from "<incoming>\<mã>"` để dùng đúng bản đó.
- Cấu hình: `[transfer] presync = true` rồi `base_dir = 'E:\TransferOS\<mã gói>'`, hoặc cờ `run --presync`.

## 7. Mã thoát

Nguồn: `crates/tos-cli/src/lib.rs` (`EXIT_*`), ADR 0017 mục 7. Test `docs_exit_codes` so bảng này với các hằng.

| Mã | Hằng | Khi nào | IT làm gì |
|---|---|---|---|
| 0 | — | xong | — |
| 1 | `EXIT_ERROR` | lỗi khác | đọc dòng `Lỗi:` và nhật ký |
| 2 | `EXIT_USAGE` | sai tham số hay file cấu hình; lựa chọn chưa hỗ trợ; nguồn mật khẩu sai cách (mục 3); `send`/`receive` chạy không người; lựa chọn gói nền bị từ chối (áp chồng gói nền đã áp, gói nền đã áp khi `send --base`, sai chế độ `[transfer]`) | sửa lệnh hay file; xem mục 4, 6 |
| 3 | `EXIT_NOT_ADMIN` | thiếu quyền admin | chạy lại bằng quyền admin |
| 4 | `EXIT_BLOCKED` | bị chặn trước khi chép; thường chưa đổi gì trên máy, trừ hai trường hợp: kiểm lại sau khi tạo hồ sơ không đạt (hồ sơ đã tạo, có trong journal: `tos-cli rollback` để gỡ) và `receive` đã nhận gói vào `incoming\` rồi mới bị chặn. Các trường hợp: kiểm tra trước không đạt; còn lần chuyển dở (`import`: của gói khác, cùng gói thì chạy tiếp; `receive`: bất kỳ lần nào, kể cả cùng gói, câu báo chỉ lệnh `import --from` để làm tiếp); hai user cũ vào cùng một tài khoản mới; máy mới từ chối nhận gói (`send`: đang áp, đã áp, đang làm nền, từ chối dọn); máy mới đang giữ gói cùng mã làm gói nền; `receive` một gói đã/đang áp hay không đọc được trạng thái của nó; **gói đang được dùng làm gói nền ở chương trình khác** (đang nhận qua mạng) hay **gói nền đang được dọn hoặc đang bận** | xử lý theo câu báo; còn lần chuyển dở thì `tos-cli rollback` hoặc `tos-cli accept` rồi chạy lại; gói đang bận thì chờ rồi chạy lại |
| 5 | `EXIT_DECLINED` | người dùng trả lời "không" (mã ghép đôi, xác nhận chép hay hoàn tác) | — |
| 6 | `EXIT_PARTIAL` | xong nhưng có mục lỗi; máy cũ: có file đọc lỗi bị bỏ qua | xem báo cáo (`tos-cli report`) |
| 7 | `EXIT_PASSWORD` | thiếu mật khẩu khi không có ai nhập; sai mật khẩu; không đọc được file mật khẩu | kiểm file mật khẩu, quyền file, biến |
| 8 | `EXIT_TIMEOUT` | hết thời gian chờ (mạng) | kiểm mạng, chạy lại (`send --resume`) |
| 9 | `EXIT_BAD_PACKAGE` | gói hỏng hay không hợp lệ; gói nền thiếu, khác, hỏng, hay không mở được; gói không mã hóa khi chạy không người hay `require_encrypted` | ghi lại gói trên máy cũ; với gói tăng dần, chép đúng gói nền vào cạnh gói |
| 10 | `EXIT_NEEDS_HUMAN` | cần người trả lời nhưng đang chạy không người | chạy lại có người, hoặc sửa cấu hình cho khỏi phải hỏi |
| 11 | `EXIT_DATA_DIR` | thư mục dữ liệu `%ProgramData%\TransferOS` (hay một mục con có sẵn: `incoming`, `packages`, `journal`, `logs`, `staging`, `reports`) không phải chỉ quản trị viên, hoặc là liên kết (junction, symlink); không ghi gì (mục 7.1) | xóa thư mục bằng quyền quản trị (mục 7.1) rồi chạy lại |
| 130 | `EXIT_CANCELLED` | bấm Ctrl+C | — |

Cách tính khi lỗi lồng nhau: lỗi mang mã riêng giữ mã đó; không có thì thư mục dữ liệu sai quyền → 11, hết thời gian
chờ → 8, gói hỏng hay băm không khớp → 9, còn lại 1. Mã 8 và 9 có thể xuất hiện ở lệnh cũ trước kia trả 1: script chỉ so `!= 0` không bị ảnh hưởng.

### 7.1. Thư mục dữ liệu sai quyền (mã 11)

`%ProgramData%\TransferOS` chỉ quản trị viên và SYSTEM được đọc, ghi, ngay từ lúc tạo (ADR 0018 mục 9). Transfer OS
không sửa quyền một thư mục có sẵn: thư mục (hay mục con `incoming`, `packages`, `journal`, `logs`, `staging`,
`reports`) không đúng mẫu, hay là liên kết, thì `tos-cli` dừng với mã 11 và giao diện báo: "Thư mục dữ liệu của
Transfer OS có quyền không đúng. Nhờ IT xóa thư mục bằng quyền quản trị rồi chạy lại." Không có gì được ghi.

- **Máy đã chạy bản thử trước CP-7 phải xóa thư mục này một lần**: bản cũ tạo thư mục với quyền kế thừa của
  `ProgramData` (mọi user được tạo file trong đó), bản mới từ chối.
- Trước khi xóa: lần chuyển dở (journal) và gói đã nhận qua mạng mất theo thư mục; lần chuyển đó không hoàn tác được
  nữa. Nếu còn lần chuyển dở, chạy `tos-cli rollback` hoặc `tos-cli accept` bằng bản cũ trước khi cập nhật.
- Xóa trong **Command Prompt chạy bằng quyền quản trị** (`rd /s` xóa liên kết như một mục, không đi vào đích của nó):

  ```bat
  rd /s /q "%ProgramData%\TransferOS"
  ```

- `rd` báo `Access is denied`: thư mục đã bị đổi quyền. Đừng dùng `takeown /R` hay `icacls /T` (hai lệnh này đi theo
  liên kết, có thể đổi quyền file hệ thống); ghi lại kết quả `dir /AL /S "%ProgramData%\TransferOS"` và báo nhóm phát
  triển.

## 8. Báo cáo và hoàn tác (máy mới)

- `tos-cli report [--package <mã gói>]`: xem báo cáo lần chuyển (mặc định: gần nhất). `[report] dir` trong cấu hình
  chép `report.json` và `report.html` vào `<dir>\<mã gói>\` sau mỗi lần `run` ở máy mới.
- `tos-cli rollback [--yes]`: hoàn tác lần chuyển gần nhất chưa được giữ.
- `tos-cli accept`: giữ kết quả lần chuyển gần nhất; sau đó không hoàn tác được nữa.
- Còn lần chuyển dở (của gói khác) thì lệnh chép mới bị chặn mã 4. Chạy `tos-cli rollback` để hoàn tác hoặc
  `tos-cli accept` để giữ, rồi chạy lại. Lần chép dở của **cùng** gói thì `import` chạy tiếp từ chỗ dừng.

## 9. Thử nghiệm 10 máy

Để sau lượt VM.
