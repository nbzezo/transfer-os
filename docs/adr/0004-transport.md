# ADR 0004 — Đường truyền mạng: ghép đôi, khối, tiếp tục (spike P0-6)

Trạng thái: đề xuất · 2026-12-08 · làn T · mã: `spikes/p0-6-transport/` (`xfer.exe`)

## Bối cảnh

P0-6 cần chứng minh truyền nhanh, tiếp tục được khi đứt, và chỉ hai máy đã xác nhận mới nói chuyện với nhau. Spike tự đứng (Cargo workspace riêng), chưa dùng `tos-package`/`tos-transport`; mục "Khớp với hợp đồng" bên dưới ghi chỗ khác ADR 0001 để P1-6 làm theo.

## Quyết định

### 1. Nền: tokio + tokio-rustls, TLS 1.3, nhà cung cấp mã hóa aws-lc-rs

- Mỗi lần chạy, mỗi bên tự tạo chứng chỉ tự ký mới bằng `rcgen` (ECDSA P-256). Máy nhận là máy chủ TLS và **bắt buộc** chứng chỉ máy khách (TLS hai chiều).
- Không có CA: bộ kiểm chứng chỉ nhận mọi chứng chỉ, **nhưng vẫn kiểm chữ ký bắt tay** (`verify_tls13_signature`), nên bên kia phải giữ khóa riêng của chứng chỉ nó đưa. Danh tính được xác nhận bằng mã 6 số.
- aws-lc-rs thay vì ring: rustls 0.23.48 đánh dấu `ring::default_provider` là lỗi thời (không có thuật toán hậu lượng tử). aws-lc-sys dựng được trên Windows MSVC không cần cmake/NASM; lần dựng đầu ~5 phút.

### 2. Ghép đôi: mã 6 số có cam kết

TLS xong, trong kênh mã hóa (R = máy nhận, S = máy gửi):

1. R → S `hello { version, commit = blake3(nonce_r) }`
2. S → R `nonce { version, nonce: nonce_s }` (32 byte ngẫu nhiên)
3. R → S `reveal { nonce: nonce_r }`; S kiểm `blake3(nonce_r) == commit`, sai thì dừng.
4. Cả hai tính `code = u64_le(blake3_derive_key("transfer-os xfer pairing code v1", fp_nhỏ ‖ fp_lớn ‖ nonce_s ‖ nonce_r)[..8]) mod 10^6`, với `fp = blake3(chứng chỉ DER)`, hai vân tay sắp xếp tăng dần nên hai bên ra cùng số.
5. **Cả hai** máy hiện mã; người dùng so và gõ `y`. R trả `accept`/`reject`. S cũng phải đồng ý mới gửi dữ liệu.

Vì sao có cam kết: nếu mã chỉ là băm hai chứng chỉ, kẻ đứng giữa (MITM) thấy chứng chỉ thật của hai bên rồi có thể thử hàng triệu chứng chỉ (ký lại một khóa, ~1 giây trên vài lõi) tới khi hai mã trùng nhau. Có cam kết thì ở mỗi phiên TLS, nonce của máy khách được chọn sau khi máy chủ đã khóa nonce của mình, nên kẻ đứng giữa không điều khiển được mã ở ít nhất một phía: xác suất lừa được = 10⁻⁶ mỗi lần thử. **Nhưng** phía cam kết (máy chủ TLS) biết mã ngay khi có nonce của máy gửi, trước khi lộ nonce của mình: kẻ giả làm máy nhận có thể lặng lẽ ngắt mọi lần thử không trùng, máy gửi chỉ thấy "lỗi kết nối" chứ không thấy mã lạ. Spike an toàn vì máy gửi không tự kết nối lại. P1-6 bắt buộc: coi mọi lần ngắt sau khi đã gửi nonce là một lần ghép đôi thất bại, giới hạn vài lần, không tự thử lại ngầm.

Vì sao máy gửi cũng phải đồng ý (thêm so với yêu cầu ban đầu "máy nhận gõ y"): dữ liệu rời khỏi máy gửi; nếu chỉ máy nhận xác nhận thì một máy lạ trong LAN (gõ nhầm IP, giả mDNS) tự "đồng ý" và nhận hết dữ liệu. Migration Assistant của macOS cũng hỏi ở máy nguồn.

Tùy chọn `--auto-accept` (chỉ cho test) và `--code <mã>` (đồng ý khi mã đúng bằng giá trị này; GUI/test có thể dùng).

### 3. Khung tin và thông điệp

Mỗi khung = `u32` little-endian độ dài + nội dung. Thông điệp là JSON có trường `t`; dữ liệu khối là khung thô ngay sau thông điệp `chunk`.

| Hướng | `t` | Nội dung |
|---|---|---|
| R→S | `hello` | `version`, `commit` |
| S→R | `nonce` | `version`, `nonce` |
| R→S | `reveal` | `nonce` |
| R→S | `accept` | `have`: các khối đã kiểm băm `{id, hash, raw_len}` (từ `received.jsonl`) |
| R→S | `reject` | — |
| S→R | `chunk` | `{id, hash, raw_len}` + một khung thô (zstd) |
| S→R | `index` | `{chunk_size, chunks[], files[{path, size, offset, hash}]}` |
| R→S | `done` | `ok`, `msg` (lỗi giải gói / sai băm, tiếng Việt) |

Giới hạn khung: trước khi đồng ý 64 KB (ai trong LAN cũng kết nối được); sau đó 256 MB cho thông điệp, `ZSTD_compressBound(64 MB)` cho dữ liệu khối. Sai phiên bản → dừng ở bước bắt tay.

### 4. Đóng gói thành khối

- Liệt kê file thường, sắp theo đường dẫn tương đối (`/`), nối thành **một luồng byte**, cắt mỗi 64 MB. File nhỏ tự nằm chung khối, file lớn tự bị chia; `index` ghi `offset` của từng file trong luồng.
- Khối nén zstd mức 1, **nhiều luồng** (`NbWorkers = số lõi / 2`): một lõi không theo kịp với dữ liệu khó nén (đo được 28 → 113 MB/s khi máy đang bận). Băm blake3 trên **dữ liệu gốc** của khối.
- Máy gửi chạy pipeline: một luồng đọc + băm + nén, kênh đệm 2 khối, tác vụ tokio mã hóa TLS và gửi. Máy nhận: tác vụ tokio nhận, luồng riêng giải nén + kiểm băm + ghi.
- Máy nhận ghi `outdir/chunks/NNNNNN.zst` (file tạm → đổi tên) **chỉ sau khi** giải nén (chặn ở `raw_len` ≤ 64 MB) và băm khớp, rồi thêm một dòng `{id, hash, raw_len}` vào `received.jsonl`.
- Cuối cùng: kiểm `index` với `received.jsonl` (đủ khối, đúng băm, `offset` liền nhau, tổng khớp), giải gói vào `outdir/files/` (kiểm lại băm từng khối đọc từ đĩa), kiểm blake3 **từng file**, ghi `index.json`, trả `done`. Đường dẫn trong index bị chặn nếu có `..`, gốc/ổ đĩa, `\` hoặc `:` (ADS).

### 5. Tiếp tục khi đứt

- Máy nhận chạy tới khi nhận đủ: mất kết nối thì quay lại chờ kết nối mới (ghép đôi lại, mã mới).
- Sau `accept`, máy gửi có danh sách khối máy nhận đã có. Nó vẫn đọc lại từ đầu (để tính băm từng file cho index), nhưng khối nào có **cùng id và cùng băm** thì bỏ qua, không nén, không gửi. Đọc + băm nhanh hơn mạng nhiều nên chi phí chấp nhận được.
- Mỗi dòng `received.jsonl` ghi bằng một lần `write_all`. Dòng cuối bị cụt (tắt ngang lúc ghi) bị cắt bỏ khi mở lại để ghi tiếp, nên không dính vào dòng mới (test `torn_log_line_is_cut_before_append`); khối có file mà không có dòng thì gửi lại và ghi đè. Chưa có test giết tiến trình nhận giữa chừng.

### 6. Tìm máy

`xfer recv` quảng bá `_xfer._tcp.local.` bằng `mdns-sd` (tắt bằng `--no-mdns`); `xfer list` dò 3 giây và in `ip:cổng  tên`. Nhập tay `host:cổng` luôn dùng được.

## Kiểm tra tự động (`cargo test` trong `spikes/p0-6-transport`)

| Test | Chứng minh |
|---|---|
| `big_transfer_survives_kill_and_resumes_without_resending` | 2 GB (2 068 file: file rỗng, tên tiếng Việt, nhiều file nhỏ, file lớn ngẫu nhiên và dạng log vắt qua ranh giới khối). Giết máy gửi khi máy nhận có ~1/4 số khối, chạy lại: `skipped` ≥ số khối đã có, `sent + skipped` = tổng; `received.jsonl` có đúng mỗi khối một lần (không khối đã kiểm nào bị gửi lại); băm độc lập mọi file nguồn = đích. |
| `tampered_chunk_is_rejected` | Máy gửi làm hỏng khối 1 sau khi băm: máy nhận báo "khối 1 sai băm", chỉ khối 0 được ghi nhận, không có `000001.zst`, không giải gói. |
| `wrong_code_or_no_accept_writes_nothing` | Máy nhận sai mã / gõ `n` → không tạo cả thư mục đích; máy gửi không đồng ý → máy nhận không nhận khối nào. |
| unit | mã ghép đôi đối xứng và đổi khi đổi bất kỳ chứng chỉ/nonce nào; `safe_join` chặn đường dẫn thoát; khối sai băm bị từ chối. |

## Số đo

Loopback `127.0.0.1`, bản release, laptop i5-8365U (4 lõi/8 luồng, 1,6 GHz), SSD NVMe, Defender bật. Gửi và nhận chạy cùng máy nên tranh CPU với nhau; hai máy thật sẽ nhẹ hơn. `mbps` = MB dữ liệu gốc / thời gian từ khối đầu tới khi gửi xong index.

| Dữ liệu | Máy rảnh | Máy bận (CPU 100% vì phiên khác đang `cargo build`) |
|---|---|---|
| 2 GB hỗn hợp của test (nén còn 1 145 MB) | 204 · 252 · 271 MB/s | 51 · 113 · 182 · 219 MB/s |
| 1,1 GB ngẫu nhiên, không nén được | 274 · 311 · 334 MB/s | — |
| Cùng 2 GB, nén zstd **một luồng** | — | 28 MB/s (lý do chuyển sang nén nhiều luồng) |

- Máy rảnh: gấp ~2,3–3,7 lần mục tiêu 90 MB/s, kể cả dữ liệu không nén được (lúc đó số đo = tốc độ dây).
- Giải gói + kiểm băm 2 GB ở máy nhận mất thêm ~12–14 giây (ghi 2 GB file mới, Defender quét); không nằm trên đường mạng.
- Test 2 GB đầy đủ (sinh dữ liệu, ngắt, tiếp tục, giải gói, băm độc lập hai cây) chạy 99 giây khi máy bận.
- **Chưa đo trên 1 GbE thật**: cần hai máy, lệnh ở mục dưới.

## Đo trên 1 GbE thật (cần 2 máy) — mục tiêu ≥ 90 MB/s

Dựng (một lần, trên máy dev): `cd spikes\p0-6-transport; cargo build --release` → chép `target\release\xfer.exe` sang cả hai máy. Hai máy cắm cáp vào cùng switch 1 GbE (không qua Wi-Fi).

Máy nhận (PowerShell **Administrator**, mở cổng tạm):

```powershell
New-NetFirewallRule -DisplayName "xfer spike" -Direction Inbound -Protocol TCP -LocalPort 7878 -Action Allow
.\xfer.exe recv D:\xfer-out --port 7878
```

Máy gửi: tạo 10 GB dữ liệu **không nén được** (nếu nén được, MB/s vượt tốc độ dây, không phản ánh mạng), rồi gửi:

```powershell
New-Item -ItemType Directory C:\xfer-src | Out-Null; $b = [byte[]]::new(64MB); $r = [Security.Cryptography.RandomNumberGenerator]::Create(); 1..10 | % { $f = [IO.File]::OpenWrite("C:\xfer-src\f$_.bin"); 1..16 | % { $r.GetBytes($b); $f.Write($b, 0, $b.Length) }; $f.Close() }
.\xfer.exe list
.\xfer.exe send C:\xfer-src --to <IP-máy-nhận>:7878
```

Hai máy hiện cùng mã → gõ `y` ở cả hai. Đọc dòng `@stats ... mbps=` ở máy gửi: đạt nếu **≥ 90**. Thử tiếp tục: Ctrl+C máy gửi giữa chừng, chạy lại lệnh `send`, `skipped=` phải > 0. Xong thì gỡ luật tường lửa: `Remove-NetFirewallRule -DisplayName "xfer spike"`.

## Khớp với hợp đồng (ADR 0001) — việc cho P1-6

- **Băm khối**: ADR 0001 băm blob **đã nén** (kiểm trước khi giải nén). Spike băm **dữ liệu gốc**: khi tiếp tục, máy gửi chỉ cần đọc + băm để biết bỏ qua khối nào, không phải nén lại, và không phụ thuộc phiên bản zstd / số luồng nén. Nếu giữ băm blob đã nén thì `has(name, blake3)` của mạng phải nén lại các khối đã có khi tiếp tục (chậm bằng tốc độ nén, vẫn nhanh hơn 1 GbE) và cần zstd cho ra kết quả y hệt giữa hai lần chạy. Đề xuất cho lead: `ChunkInfo` thêm `raw_blake3`, `has` so theo nó. Không tự đổi hợp đồng.
- **Index**: spike dùng `offset` trong luồng nối; hợp đồng dùng `Segment { item, chunk, offset, len, file_offset }`. Tương đương; P1-6 dùng `Segment`.
- **`put` chỉ Ok khi bên nhận đã kiểm + flush**: cần ack từng khối. Một vòng ack/64 MB tốn ~0,2% ở RTT 1 ms, nhưng vẫn phải giữ pipeline (đọc/nén khối sau trong lúc chờ ack khối trước), nếu không nén và gửi chạy nối tiếp.
- **fsync**: spike không fsync (mất điện có thể để dòng `received.jsonl` cho khối chưa xuống đĩa; giải gói kiểm băm lại nên phát hiện được, nhưng phải gửi lại thủ công). P1-6: fsync file khối trước khi ghi dòng/ack.

## Hạn chế đã biết (spike)

- Cắt khối theo luồng nối: một file đổi kích thước làm lệch mọi khối sau → tiếp tục phải gửi lại phần sau. Bản thật đọc từ snapshot VSS nên nguồn không đổi giữa hai lần chạy.
- Bỏ qua symlink/junction, thư mục rỗng, ACL, thời gian, ADS; tên file phải là Unicode hợp lệ; chưa chặn tên thiết bị (`CON`...) — `LogicalPath::validate` của hợp đồng đã làm.
- Chưa có timeout/keepalive khi bên kia treo, chưa giới hạn số lần thử ghép đôi (mỗi lần sai cần người dùng thấy và từ chối).
- Một kết nối TCP. Đủ cho 1 GbE; 10 GbE / USB4 có thể cần nhiều luồng song song (đo ở P1-6).
- Windows hỏi tường lửa khi `recv` nghe trên `0.0.0.0` lần đầu; bản thật (P1-6) tạo luật tạm qua agent và xóa khi xong.

## Từ review PR #6 (phải sửa ở P1-6)

- **Ghim chứng chỉ**: sau lần ghép đôi đầu, ghim vân tay hai bên; chỉ nhận tiếp tục từ đúng chứng chỉ đó, không bắt người dùng so mã mới mỗi lần đứt.
- **Gắn mã với phiên TLS**: đưa thêm `export_keying_material` của rustls vào hàm tính mã, không chỉ chứng chỉ + nonce.
- **Băm dữ liệu gốc** nghĩa là phải giải nén trước khi kiểm (ADR 0001 kiểm trước khi giải nén). Giới hạn `raw_len` ≤ 64 MB đỡ được bom nén, nhưng phải ghi đánh đổi này vào đề xuất `raw_blake3`.
- **Tên blob trên dây**: gửi tên `chunks/NNNNNN.zst` thay vì `u32` và gọi `check_blob_name` khi nhận (id 7 chữ số hiện phá `is_valid_blob_name`).
- **Mỗi `package_id` một thư mục** cho `received.jsonl` và `files/` (ADR 0001 §5).
- **Số từ mạng**: cộng `offset`/`size` bằng `checked_add`; đường dẫn trong index qua `LogicalPath::validate` và kiểm trùng (kể cả chỉ khác hoa thường).
- **Đo tốc độ tới khi nhận `done`**: `mbps` hiện dừng lúc ghi xong index, còn tới ~4 khối chưa kiểm ở máy nhận, số loopback 2 GB có thể cao hơn thật tới ~12%.
- **Timeout bắt tay**: máy nhận chỉ phục vụ một phiên, một kết nối TCP treo là chặn hết.
- Danh sách `have` đọc với giới hạn 256 MB chỉ chấp nhận được vì đọc **sau** khi máy gửi đã xác nhận mã; giữ thứ tự này.
- **CI chưa chạy spike** (gốc `Cargo.toml` loại `spikes/`). Làn Q thêm `cargo test --manifest-path spikes/p0-6-transport/Cargo.toml` với `XFER_TEST_MB=256`, hoặc bỏ spike khi P1-6 xong.
- **P0-6 chưa xong** tới khi đo ≥ 90 MB/s trên 1 GbE thật (mục trên).
