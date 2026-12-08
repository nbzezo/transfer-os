# ADR 0006 — Băm khối trên blob đã nén; trait sink/source nằm ở tos-package (P1-4)

Trạng thái: đề xuất · 2026-12-08 · làn M · mã: `crates/tos-package/src/{write,read}.rs`

## Bối cảnh

ADR 0001 băm `ChunkInfo::blake3` trên blob **đã nén** để kiểm trước khi giải nén. Spike P0-6 (ADR 0004) băm **dữ liệu gốc** để khi tiếp tục máy gửi không phải nén lại, và đề xuất thêm `ChunkInfo::raw_blake3`. Review PR #6 ghi đánh đổi: băm dữ liệu gốc nghĩa là phải giải nén dữ liệu chưa kiểm.

## Quyết định

1. **Giữ hợp đồng: `blake3` là băm blob đã nén. Không thêm `raw_blake3`.** Schema không đổi.
   - Bên đọc kiểm `stored_size` + băm trước, rồi mới đưa byte vào bộ giải nén zstd (mã C). Băm và index đến từ **cùng một nguồn không tin cậy**, nên băm khớp chỉ chứng minh blob đúng là blob index mô tả (chặn hỏng/sửa trên đường truyền hoặc trên ổ), không chứng minh blob vô hại. Thứ chặn bom nén là giới hạn giải nén theo `raw_size` (≤ `CHUNK_SIZE`, `validate` đã kiểm).
   - Một băm cho mọi nơi: `has(name, blake3)` của ổ rời và mạng, `received.jsonl`, `index.json` cùng một giá trị; bên nhận kiểm blob trên đĩa không cần giải nén.
   - Cái giá: khi tiếp tục, máy gửi phải đọc **và nén lại** từng khối để biết băm. Đo (bản release, i5-8365U đang 100% CPU vì phiên khác biên dịch): nén + băm ≈ 245 MB/s dữ liệu gốc, vẫn nhanh hơn 1 GbE (~110 MB/s). Khối bên nhận đã có thì bỏ qua phần gửi.
2. **Nén nên tất định** để cùng dữ liệu ra cùng băm giữa hai lần chạy: zstd mức 1 cố định (`ZSTD_LEVEL`), phiên bản zstd khóa bằng `Cargo.lock`, bộ nén tạo bằng một hàm chung `write::compressor`. zstd đa luồng cho cùng kết quả **miễn là số worker ≥ 1** (0 là chế độ một luồng, ra byte khác); `compressor` luôn đặt `NbWorkers` ≥ 1 (= số lõi / 2, theo ADR 0004). Test `compression_is_deterministic` và `..._for_a_full_chunk` (gần 64 MB) so 1, 2, 4 luồng. Nếu kết quả có khác (đổi mức, đổi phiên bản zstd, máy khác), `has` trả `false` và khối được gửi lại: chỉ ảnh hưởng tốc độ tiếp tục, không ảnh hưởng đúng sai.
3. **`PackageSink` / `PackageSource` chuyển từ `tos-transport` sang `tos-package`** (giữ nguyên tên, chữ ký, doc). Lý do: writer/reader cần hai trait này, mà `tos-transport` đã phụ thuộc `tos-package` (`is_valid_blob_name`), Cargo không cho phụ thuộc vòng. `tos-transport` chỉ còn `pub use tos_package::{PackageSink, PackageSource}` và `check_blob_name`, nên đường dẫn `tos_transport::PackageSink` vẫn dùng được, làn T không phải sửa gì. Lead đã duyệt sửa file làn T này (review PR #9).

## Hành vi writer/reader (cho làn T và C)

- Writer nối mọi luồng (theo thứ tự mục trong manifest, luồng chính rồi các ADS) thành một dòng byte, cắt mỗi 64 MB: file nhỏ chung khối, file lớn trải nhiều khối. Khối đánh số từ 0. Luồng dài khác kích thước trong manifest → lỗi (nguồn đổi giữa lúc quét và lúc đóng gói).
- Thứ tự blob: các khối, rồi `index.json`, cuối cùng `manifest.json`, rồi `finish()`. **Có `manifest.json` = gói đã đủ**; đứt giữa chừng thì chưa có manifest. Index và manifest luôn `put` lại (nhỏ).
- Pipeline: luồng gọi đọc + nén + băm, một luồng riêng `has`/`put` (kênh đệm 1 khối, tối đa ~3 khối trong RAM). Sink cần `Send`, nguồn dữ liệu không cần. Đo với dây giả 110 MB/s: tổng ≈ max(đóng gói, gửi) chứ không phải tổng hai số (test `measure_pipeline`, `#[ignore]`).
- Reader: `PackageReader::open(source)` đọc + `validate` manifest và index, trả `(Manifest, reader)`; `item_data(id)` trả `ItemData` cho applier. Mỗi khối: kiểm kích thước + băm → giải nén vào bộ đệm đúng `raw_size` (vượt là lỗi, chặn bom nén) → kích thước ra phải đúng `raw_size`. Giữ một khối đã giải nén trong bộ nhớ.
- `validate` thêm: số khối ≤ 999 999 (`MAX_CHUNK`, giới hạn của tên 6 chữ số); đường dẫn file/thư mục không trùng (so `PathRoot` + `rel` viết thường, vì NTFS không phân biệt hoa thường); tên ADS trong một file không trùng (viết thường).

## Chưa làm (việc sau)

- `PackageSource::get` nên nhận kích thước mong đợi (`stored_size` từ index) để đường truyền từ chối blob quá lớn trước khi đọc hết vào RAM. Đổi trait nên cần ADR riêng.

- Đọc và nén vẫn nối tiếp trên luồng gọi; nếu đọc từ VSS chậm thì tách thêm một tầng (đo ở P1-11/P1-12 với dữ liệu thật).
- `FileItem::blake3` (băm từng file) chưa được writer điền; tính toàn vẹn dựa vào băm khối.
- Một file không mở hoặc đọc được làm hỏng cả lần đóng gói; lõi nên lọc trước hoặc bỏ mục khỏi manifest.
