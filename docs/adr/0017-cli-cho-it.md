# ADR 0017 — CLI cho IT (P6-5): file cấu hình, mẫu phòng ban, chạy không người, mã thoát

Trạng thái: đã duyệt · 2026-12-10 · lead chính · làn C (chỉ nội bộ `tos-cli`, không đổi hợp đồng `tos-model`,
`tos-ipc`, `tos-package`, `docs/schema`) · liên quan: ADR 0004 (ghép đôi), ADR 0008 (che bí mật), ADR 0015 (mã hóa gói,
mục 2 và 7) · phản biện thiết kế: Codex (chỉ đọc), cuối tài liệu.

## Bối cảnh

IT cần chạy chuyển máy hàng loạt bằng script (Intune, GPO, file .bat) với cùng một bộ lựa chọn cho cả phòng ban, không
có người ngồi trả lời câu hỏi, và đọc kết quả bằng mã thoát. `tos-cli` hiện chỉ có lệnh con với cờ, hỏi y/n trên bàn
phím và có mã thoát 0–6, 130.

## Thiết kế

### 1. Lệnh `run`

```
tos-cli run --config <file.toml> [--role source|target] [--non-interactive] [--dry-run] [--summary-json <file>]
            [--presync | --base <mã gói>]
```

- Đọc file cấu hình rồi chạy đúng một việc: `export` | `send` (máy cũ) hoặc `import` | `receive` (máy mới), qua đúng
  hàm của lệnh con tương ứng (không có đường chạy thứ hai). Lệnh con cũ giữ nguyên.
- `--role` ghi đè `role` trong file, để một mẫu phòng ban có cả `[source]` lẫn `[target]` dùng cho cả hai máy.
- `--non-interactive` ghi đè `unattended = false` trong file (chỉ bật, không tắt được bằng cờ).
- `--presync` / `--base <mã gói>` (sửa 2026-12-12, P6-3 (b)): ghi đè **cả** bảng `[transfer]` (mục 5); cặp này là một
  lựa chọn, nên `--base` trên dòng lệnh bỏ cả `presync = true` của file (kể cả `base_dir`). Chỉ với máy cũ;
  `--base` (mã gói trên máy mới) chỉ với `mode = "send"`, `--presync` với cả `send` lẫn `export` (sửa 2026-12-12,
  P6-3 (a2)). Quy tắc "cờ
  thắng cấu hình" chỉ có nghĩa với `run` **khi có cờ**: không cờ thì dùng bảng `[transfer]`; lệnh con `send` không đọc
  file cấu hình nên chỉ có cờ.
- `--dry-run` (chạy thử, không ghi gì):
  - máy cũ, `export`: kiểm ổ ghi gói như `export` (không ổ hệ thống, không ổ chứa dữ liệu chuyển) rồi quét như
    `scan`; `send`: như `scan`;
  - máy mới, `import`: đọc gói, ánh xạ user, kiểm tra trước, báo còn lần chuyển dở của gói khác (chỉ đọc), rồi dừng
    trước khi tạo thư mục journal, hỏi, tạo hồ sơ hay chép; nhật ký chỉ ra màn hình;
  - máy mới, `receive`: mã 2 (nhận gói qua mạng là ghi lên máy).

### 2. Định dạng file (TOML, `version = 1`)

```toml
version = 1
base = "chung.toml"        # tùy chọn, một cấp, tương đối với thư mục của file này
role = "target"            # source | target
unattended = true

[source]
mode = "export"            # export | send
to = 'E:\'                 # export: thư mục; send: "ip:cổng" hoặc tên máy
users = ["an", "binh"]     # bỏ trống = mọi user
# retry_minutes = 10       # chỉ với send
# resume = "<mã gói>"      # chỉ với send: gửi tiếp lần trước

[target]
mode = "import"            # import | receive
from = 'E:\'
# package = "<mã gói>"     # chỉ với import, khi thư mục có nhiều gói
# port = 47820             # chỉ với receive
on_conflict = "keep-both"  # keep-both | overwrite | skip
[target.user_map]
an = "an.nguyen"

[package]
encrypt = false            # true: chưa hỗ trợ (mục 5)

# [transfer]               # máy cũ (mục 5); máy mới bỏ qua
# presync = true           # gửi trước (send: phải mã hóa; export: không bắt buộc)
# base = "<mã gói>"        # chỉ send: gửi tăng dần trên bản gửi trước đang nằm trên máy mới
# base_dir = 'E:\<mã gói>' # chỉ export: gói tăng dần trên gói nền nằm ngay trong `source.to`

# [cloud]                  # chưa hỗ trợ ở máy mới (mục 5); máy cũ bỏ qua
[report]
dir = 'C:\IT\bao-cao'      # máy mới: chép report.json/report.html vào <dir>\<mã gói>\
```

- Khóa lạ ở mọi cấp → lỗi (bắt gõ sai). `version` khác 1 → lỗi. Khóa không thuộc chế độ đã chọn (ví dụ
  `retry_minutes` với `export`, `from`/`package` với `receive`, `port` với `import`) → lỗi, không lặng lẽ bỏ qua.
- `base`: đọc file nền, rồi trộn file này lên trên (bảng trộn từng khóa, giá trị khác thay hẳn, mảng thay hẳn,
  `user_map` gộp theo tên). File nền không được có `base` (một cấp, không vòng). Mỗi file được kiểm khóa lạ, khóa mật
  khẩu và bảng chưa hỗ trợ riêng để báo đúng file, đúng dòng; `encrypt` xét theo giá trị cuối sau khi trộn.
- Đường dẫn tương đối trong `to`/`from`/`report.dir` giữ nguyên nghĩa của lệnh con (theo thư mục làm việc); mẫu nên
  dùng đường dẫn tuyệt đối.
- Mẫu phòng ban: thư mục `templates\` cạnh exe; repo kèm `crates/tos-cli/templates/` gồm `chung.toml` và hai mẫu
  phòng ban dùng `base`, không chứa dữ liệu thật. Test đọc đúng các file đó.

### 3. Thông báo lỗi cấu hình

Tiếng Việt, gồm tên file, dòng, cột, tên khóa (đầy đủ, ví dụ `target.on_conflict`) và giá trị được phép nếu là kiểu liệt
kê (danh sách cố định theo khóa, không đọc từ lỗi của thư viện vì lỗi đó chứa giá trị). **Không trích giá trị** người
dùng ghi, không nối nguyên văn lỗi của thư viện TOML (theo tinh thần ADR 0008: giá trị có thể là đường dẫn hay tên
user); tên user trong `user_map` là dữ liệu nên lỗi ở đó chỉ nêu `target.user_map`. Lỗi kiểm nghĩa sau khi trộn (thiếu
khóa, mạng khi không người...) không có dòng/cột. Mã thoát 2.

### 4. Chạy không người

- Không đọc bàn phím: câu hỏi y/n nào cũng thành "không", in câu hỏi ra stderr kèm "đang chạy không người", và lệnh kết
  thúc mã **10** (thay cho mã 5). Không bao giờ chờ stdin.
- File cấu hình là sự đồng ý chép (`yes = true`) ở máy mới; dòng in ra ghi "đồng ý theo file cấu hình".
- `send`/`receive` + không người → lỗi cấu hình mã 2: ghép đôi mạng cần người so mã 6 số (ADR 0004). Không thêm cách
  bỏ qua mã.

### 5. Mật khẩu gói (P6-2c) và lựa chọn chưa hỗ trợ

Mật khẩu gói (sửa 2026-12-11, P6-2c; ADR 0015 mục 7):

- Bảng `[package]`, dùng chung cho hai vai: `encrypt` (máy cũ, mặc định `true`), `password_file` (đường dẫn tới file
  mật khẩu; tương đối thì tính từ thư mục của file cấu hình ghi khóa đó), `require_encrypted` (máy mới, mặc định
  `false`: gói không mã hóa → mã 9, không hỏi). Mỗi khóa lấy giá trị cuối (file chính thắng file nền).
  `encrypt = false` đi cùng `password_file` → mã 2.
- Khóa `password` ở bất kỳ đâu vẫn bị từ chối với thông báo riêng "không ghi mật khẩu trong file cấu hình" (cả trong
  `[cloud]`, `[report]` và khi là tên user trong `user_map`).
- Nguồn mật khẩu theo thứ tự: `--password-file` (hoặc `password_file`) → biến `TOS_PACKAGE_PASSWORD` → hỏi bàn phím
  không hiện chữ (`tos_win::read_console_password`: đọc `CONIN$` vào bộ đệm xóa được; không có cửa sổ lệnh hoặc chạy
  không người thì không hỏi: thiếu mật khẩu → mã 7). Có cả file lẫn biến → mã 2.
  File: UTF-8, bỏ BOM và **đúng một** `\n`/`\r\n` cuối, không cắt gì khác. File hay biến rỗng → mã 2. Không bao giờ
  nhận mật khẩu từ đối số: `--password` (có giá trị hay không) → mã 2 với lý do cố định, không in giá trị.
- `tos-cli` và `tos-agent` gọi `take_env_var_at_startup` của `tos-win` đầu tiên trong `main`, trước mọi luồng. Agent
  không dùng biến này nhưng vẫn xóa: khi GUI mở agent bằng `ShellExecuteExW` "runas", agent thừa hưởng môi trường
  của GUI.
- Giới hạn đã biết: người (hay script) đặt biến bằng `SetEnvironmentVariable` trong tiến trình cha có thể để lại bản
  cũ trong vùng heap của khối môi trường tiến trình đó; `tos-cli` chỉ xóa được bản trong tiến trình của mình. Ưu tiên
  `password_file` có DACL chỉ cho người chạy (tài liệu IT, P6-7).
- `export`/`send` mã hóa mặc định; `--no-encrypt` (hoặc `encrypt = false`) để tắt, in cảnh báo ADR 0008 mục 5, và
  đi cùng file hay biến mật khẩu → mã 2. `import` gói mã hóa: mật khẩu từ file/biến sai → mã 7 ngay; hỏi bàn phím thì
  tối đa 3 lần sai rồi mã 7. `import` gói không mã hóa: có người thì hỏi "Gói này KHÔNG mã hóa, vẫn nhập?"; chạy
  không người hoặc `require_encrypted` → mã 9, không hỏi. `receive` gói mã hóa cần mật khẩu như `import`; thiếu hay
  sai thì gói vẫn nằm trong `incoming\` để `import` sau.

Gửi trước và gửi tăng dần qua mạng (P6-2c mục 6, ADR 0016 mục 5–7), bám đúng trình tự của agent nguồn (b2):

- `send --presync`: gói đầy đủ có `presync = true`; máy mới (agent) giữ, chưa áp. `send --base <mã gói>`: gói tăng
  dần trên bản gửi trước đó, chỉ gửi phần đã đổi. Cả hai bắt buộc mã hóa: đi cùng `--no-encrypt`/`encrypt = false`
  → mã 2. `--presync` cùng `--base` → mã 2 (clap, và kiểm lại trong `send_with`). `--base` không phải mã gói, hoặc
  trùng mã của chính lần gửi (`--resume`) → mã 2. Mọi kiểm này chạy trước khi nối mạng.
- Argon2 cho gói mới chạy trước khi nối. `--base`: ghép bằng mã; gói nền không có trong danh sách máy mới cho dùng ở
  lần ghép bằng mã → mã 9 câu cố định, hủy ghép, không gửi gì (như `start` của agent trả `BASE_NOT_LISTED`). Có thì
  `fetch` `index.json` + `manifest.json`, **bỏ kết nối**, mở gói nền bằng chính mật khẩu lần này (Argon2 theo mã gói
  nền) khi không giữ kết nối, rồi nối lại máy đã ghim và `open` gói tăng dần. Mật khẩu chỉ giữ tới lúc đó rồi xóa.
- Gói nền không dùng được (khác mật khẩu, không phải bản gửi trước, mã khác), hoặc máy mới từ chối gói nền về sau
  (không còn trong danh sách khi nối lại, `BaseRefused` khác `Applied`) → một câu cảnh báo cố định, gửi bản đầy đủ,
  mã 0 (như agent). Máy mới báo gói nền **đã áp** (`BaseRefused(Applied)`, lúc `fetch` hay `open`) → dừng mã 2 với lý
  do cố định của làn T (ADR 0016 mục 7), không gửi bản đầy đủ thay; agent thì gửi bản đầy đủ vì GUI có người xem.
- Cấu hình (sửa 2026-12-12, P6-3 (b); ADR 0016 mục 5): bảng `[transfer]` với `presync` (bool) và `base` (mã gói).
  Bảng dùng chung, máy mới bỏ qua. Bảng là **một lựa chọn** (sửa 2026-12-12, lead chính sau #172), không trộn từng
  khóa như `[package]`: file chính có bất kỳ khóa nào của `[transfer]` thì thay cả bảng của file nền (file nền
  `presync = true`, file chính `base = "X"` → gửi tăng dần trên X, không thành "cả hai cùng bật"); file chính không
  có khóa nào thì dùng bảng của file nền.
  Máy cũ, `mode = "send"`: `presync`, `base` (`base_dir` → mã 2). Cùng các kiểm
  như cờ `send`, khi **đọc cấu hình**, trước khi nối mạng, mã 2, không trích giá trị: cả hai cùng bật; đi cùng
  `encrypt = false`; `base` không phải mã gói (kể cả chuỗi rỗng hay toàn khoảng trắng: không lặng lẽ gửi bản đầy
  đủ); `base` trùng `source.resume`. Cờ `run --presync`/`--base` thắng cả bảng khi có cờ (mục 1); cờ đó ở máy mới
  → mã 2, `--base` với `export` → mã 2.
- Xuất tăng dần ra ổ rời (sửa 2026-12-12, P6-3 (a2), hợp đồng mục 2; ADR 0016 mục 4, 6): `export --presync` ghi gói
  đầy đủ có `presync = true` (không bắt buộc mã hóa ở ổ rời). `export --base <thư mục>` ghi gói tăng dần trên gói nền
  ở thư mục đó: file không đổi (cùng cỡ, cùng ngày sửa) mượn khối của gói nền, chỉ ghi phần đổi; màn hình in số byte
  phải ghi và số byte mượn; dòng tiến độ (cả `send`) tính theo byte phải ghi, tính lại sau khi bỏ mục đọc lỗi. Cấu hình: `[transfer] presync` và `base_dir` (chỉ với `mode = "export"`; `base` chỉ với
  `send`, không đổi nghĩa theo mode; chuỗi rỗng = không có). Kiểm, theo thứ tự, trước khi quét hay ghi gì:
  - `--presync` cùng `--base` (hay `presync` cùng `base_dir`) → mã 2;
  - tên thư mục gói nền không phải mã gói, hay thư mục không nằm **ngay trong** `--to` (`import --from` tìm gói nền
    cạnh gói tăng dần theo mã, không có `--base`) → mã 2, câu lỗi bảo chép gói nền vào cùng thư mục đích;
  - thư mục gói nền hay thư mục cha là liên kết → mã 2 (chỉ kiểm lúc mở; toàn vẹn dựa vào băm `BaseRef` trong gói
    mới và lần băm lại khi nhập);
  - chưa có `manifest.json` (gói dở hay không có gói) → mã 9; `index.json` mang mã khác tên thư mục → mã 9, trước
    Argon2;
  - mã hóa của gói mới theo **gói nền thật** (`BaseInput::open_encrypted` bằng mật khẩu lần này, hay `BaseInput::open`):
    gói nền rõ mà lần này mã hóa → mã 2; gói nền mã hóa mà lần này `--no-encrypt` → mã 7 (thiếu mật khẩu); sai mật
    khẩu → mã 7; gói nền hỏng hay là gói tăng dần → mã 9;
  - khối nền chỉ kiểm **có mặt và đúng cỡ** theo index nền (không phải kiểm toàn vẹn; máy mới băm lại) → thiếu mã 9.
  Thư mục gói nền không bao giờ bị ghi hay dọn. Kiểm chung với agent `ExportTo { base_dir }`
  (`tos_core::export_base`). `run --dry-run` với `base_dir`: chỉ kiểm tên và vị trí, không mở gói nền.
- `tos-cli receive` cho gói nền như agent (sửa 2026-12-12, P6-3 (a1), #164): danh sách gói nền, `Fetch`, giữ gói nền
  bằng khóa dùng `held.lock`; áp gói tăng dần đã nhận cùng gói nền (`receive` và `import --from "<incoming>\<mã>"`),
  rồi dọn cả hai qua `ReceivedStore::remove_received`. `tos-cli receive` nhận bản gửi trước (`presync` trong manifest
  đã xác thực): giữ gói trong `incoming\`, không áp, không xóa, mã 0 (ADR 0016 mục 5); `import --from` gói đó vẫn áp
  như gói thường (máy cũ hỏng).
- Nhập gói tăng dần từ ổ rời (sửa 2026-12-12, P6-3 (a2) PR 3b, hợp đồng mục 3; ADR 0016 mục 5, 7): `import --from
  <thư mục gói>` tìm gói nền cạnh gói tăng dần, `<cha>\<mã gói nền>` (không có cờ chọn chỗ khác; chép gói nền vào cùng
  thư mục). Kiểm, trước khi hỏi hay đụng máy: thiếu gói nền → mã 9 ("không thấy gói nền <P> cùng thư mục với gói tăng
  dần"); gói nền khác (băm không khớp), là liên kết, hay mã gói nền ghi trong gói không hợp lệ → mã 9; mật khẩu đúng
  với gói tăng dần mà sai với gói nền → mã 9 ("mật khẩu khác hoặc gói nền hỏng"), không đếm (như `export --base`);
  mọi khối của gói tăng dần và mọi khối nền được mượn được băm lại theo dấu của lần mở khóa → thiếu/hỏng mã 9. Gói
  trên ổ rời không bao giờ bị ghi hay dọn (cả gói nền). Mỗi lần áp từ ổ rời ghi `state.json` `via = drive` của gói đó
  (ADR 0016 mục 5), sau khi đã cầm journal. `import --from` một gói ổ rời đã áp (hay đã hoàn tác) **vẫn áp lại được**,
  có chủ ý (người chạy lệnh chọn áp lại); khác đường mạng, nơi gói đã áp không được nhận đè hay mở lại. Từ chối mã 2, chưa đổi gì trên máy:
  - gói cùng mã đã nhận qua mạng trên máy này → câu chỉ lệnh `import --from "<incoming>\<mã>"`; gói nằm trong
    `incoming\` mà không có `state.json` nhận qua mạng đọc được → mã 9;
  - gói tăng dần trên gói nền đang áp / đã áp trên máy này (theo `state.json`, hay theo marker journal khi journal còn
    bước, với gói ổ rời áp trước (a2)), hoặc gói nền đã làm nền cho gói tăng dần khác;
  - gói đầy đủ đã làm nền cho một gói tăng dần đã áp ("áp chồng sẽ trộn lẫn"), cả `import` lẫn `receive`.

Chưa hỗ trợ (từ chối rõ, mã 2, không lặng lẽ bỏ qua):

- `[cloud]` trên máy mới: tới khi P6-3 (`tos_transport::cloud`) gộp. Máy cũ: bỏ qua (Lead-P6, quyết định 5).
- `[apps]`: tới khi ADR 0013 gộp; sau đó theo ghi chú Lead-P4 (`default = "suggested"`, `[apps.choose]`).

### 6. `--summary-json`

File JSON nhỏ, ghi cả khi lệnh lỗi (trừ lỗi tham số/cấu hình mã 2, khi chưa biết vai trò máy):
`{"version":1,"exit_code","role","mode","package_id","items_ok","items_failed","items_skipped","manual_tasks","report_path"}`
(số đếm và đường dẫn có thể `null`). Không chứa manifest, payload, nội dung báo cáo hay mật khẩu.

- Không đi cùng `send` hay `--dry-run` (mã 2).
- Máy mới: đường dẫn bất kỳ. Số đếm lấy từ báo cáo do chính lần chạy này ghi (`started_unix` không sớm hơn lúc bắt
  đầu; `import` còn phải đúng mã gói tính theo quy tắc của `import --from`); không có thì để `null`, không lấy báo cáo
  của lần khác.
- Máy cũ (chỉ đọc): chỉ nhận **tên file** gồm chữ, số, `.`, `_`, `-`, đuôi `.json` (không thư mục, không `:` của
  luồng phụ NTFS), khác tên các file của gói. Ghi vào thư mục gói trên ổ rời (`<to>\<mã gói>\`) bằng tạo mới
  (`create_new`, không đi theo file có sẵn). Gói được nhận ra là gói **đóng xong trong lần chạy này** (có
  `manifest.json` sau lệnh mà trước lệnh chưa có). Thư mục gói phải là thư mục thật (không junction/symlink) và, sau khi
  giải mọi liên kết trên đường dẫn, không nằm trên ổ hệ thống. Không thỏa → không ghi, in cảnh báo (lệnh đã lỗi) hoặc
  mã 1 (lệnh đã xong): không bao giờ ghi lên ổ của máy cũ. Còn khe kiểm-rồi-ghi (người có quyền ghi ổ rời đổi thư mục
  thành liên kết giữa hai bước); chấp nhận vì `export` có cùng giả định về ổ đích.

### 7. Mã thoát (giữ mã cũ, thêm mới; áp cho mọi lệnh)

| Mã | Nghĩa |
|---|---|
| 0 | xong |
| 1 | lỗi khác |
| 2 | sai tham số hoặc file cấu hình, hoặc lựa chọn chưa hỗ trợ |
| 3 | thiếu quyền admin |
| 4 | kiểm tra trước không đạt / còn lần chuyển dở (chưa đổi gì) / máy mới từ chối nhận gói (`send`) |
| 5 | người dùng từ chối |
| 6 | xong nhưng có mục lỗi |
| 7 | cần mật khẩu (không có ai nhập) / sai mật khẩu / không đọc được file mật khẩu |
| 8 | hết thời gian chờ (mạng; đồng bộ đám mây sau P6-3) |
| 9 | gói hỏng hoặc không hợp lệ |
| 10 | cần người trả lời nhưng đang chạy không người |
| 130 | Ctrl+C |

Ánh xạ: lỗi mang mã riêng (`Fail`) giữ mã đó; nếu không, dò chuỗi nguyên nhân: `tos_transport::Error::Timeout` hoặc
`io::ErrorKind::TimedOut` → 8; `ModelError::InvalidPackage` hoặc `tos_transport::Error::HashMismatch` → 9; còn lại 1.
Mã 7 gắn bằng `Fail(7)` ở chỗ hỏi/đọc mật khẩu (P6-2c): `tos-package` (#88) trả sai mật khẩu dưới dạng
`ModelError::InvalidPackage`, nên nếu không bọc sẽ thành 9. Mã gói trong manifest khác tên thư mục (`target.rs`) → 9.
`send`: máy mới từ chối theo trạng thái gói trên máy đó (`OpenRefused`: đang áp, đã áp, đang làm nền; `PruneRefused`;
ADR 0015 mục 7, ADR 0016 mục 5) → `Fail(4)` với lý do cố định của làn T, dừng ngay, không thử nối lại tới hết
`--retry-minutes`. `send --base` mà gói nền không có trên máy mới (lần ghép bằng mã) → `Fail(9)`; máy mới báo gói nền
đã áp → `Fail(2)` (ADR 0016 mục 7). `import --from` gói tăng dần (mục 5): thiếu, sai hay hỏng gói nền (kể cả mật khẩu
không mở được gói nền) → `Fail(9)`; áp chồng lên gói nền đã áp, gói đầy đủ đã làm nền, hay trùng mã với gói nhận qua
mạng → `Fail(2)`.

### 8. Mã gói

`new_package_id`: 16 byte từ `getrandom` (nguồn ngẫu nhiên của hệ điều hành), 32 ký tự hex thường (ADR 0015 mục 2 giao
làn C). Không lùi về băm thời gian; lỗi nguồn ngẫu nhiên → lỗi lệnh mã 1.

## Hệ quả

- Thêm phụ thuộc vào `tos-cli/Cargo.toml`: `toml` 1 (không bật `display`), `serde` (derive), `getrandom` 0.4 —
  đều đã có trong `Cargo.lock` của workspace; `Cargo.lock` đổi (ngoài làn, ghi trong PR).
- Mã 8, 9 mới có thể xuất hiện ở lệnh con cũ trước kia trả 1. Script cũ chỉ so `!= 0` không bị ảnh hưởng.

## Phương án đã loại

- JSON/YAML cho file cấu hình: JSON không có chú thích; YAML có nhiều cách hiểu ngầm. TOML đã quen với IT Windows
  (giống INI) và có thư viện thuần Rust.
- Nhiều cấp `base`: khó đoán giá trị cuối; một cấp đủ cho "chung + phòng ban".
- Cho phép mạng không người bằng mã ghép đôi cố định trong file: phá ADR 0004 (mã là bí mật dùng một lần).

## Phản biện thiết kế (Codex, chỉ đọc, 2026-12-10)

Đã sửa: (1) danh sách giá trị được phép đọc từ lỗi serde có thể lộ giá trị → danh sách cố định; (2) file tóm tắt ở máy
cũ có thể đi qua junction về ổ hệ thống → kiểm thư mục thật, giải liên kết, `create_new`; (3) tóm tắt máy mới có thể lấy
báo cáo của lần khác → lọc theo `started_unix` và mã gói; (4) khóa của chế độ khác bị lặng lẽ bỏ qua → lỗi; (5)
`encrypt = true` ở file nền chặn cả khi file chính ghi `false` → xét giá trị cuối; (6) `password` trong `[cloud]`,
`[report]`, `user_map` lọt → từ chối; (7) tên `manifest.json:x.json` (luồng phụ NTFS) → giới hạn ký tự; (8) tên user
trong `user_map` lộ trong lỗi kiểu → chỉ nêu `target.user_map`. (9) panic khi không có nguồn ngẫu nhiên → lỗi mã 1. Giữ nguyên, ghi rõ ở
trên: không ghi tóm tắt khi lỗi cấu hình (mục 6), lỗi kiểm nghĩa không có dòng/cột và inline table chỉ báo tên bảng
(mục 3).
