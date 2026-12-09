# ADR 0012 — Chứng chỉ cá nhân có khóa riêng (P2-11): PFX nhỏ trong payload

Trạng thái: đã duyệt · 2026-12-09 (người dùng quyết qua phiên điều phối) · làn M (tài liệu) + cài đặt ở làn W ·
liên quan: ADR 0008 (che bí mật), ADR 0010 (luồng dữ liệu cho cài đặt)

## Bối cảnh

P2-11 chuyển chứng chỉ cá nhân có khóa riêng xuất được (store `CurrentUser\My`) của user, chạy trong phiên user. Dữ liệu
không có file nguồn: collector xuất bằng API (`PFXExportCertStoreEx`) ra một khối PFX trong bộ nhớ, có mật khẩu.

ADR 0010 quy định "nội dung file luôn đi bằng luồng" và luồng cần `SettingStream.source` là file trên đĩa (đọc trong bản
chụp VSS). ADR 0010 mục Hệ quả để ngỏ dữ liệu xuất từ API: "cần ADR khác khi làm P2-11/P2-13". ADR này chốt cách chở.

Gói chưa mã hóa tới P6-2 (ADR 0008 mục 5).

## Quyết định (phương án A)

1. **PFX chỉ gồm chứng chỉ lá và khóa riêng của nó.** Collector chép chứng chỉ (kèm khóa) vào một store bộ nhớ
   (`CertOpenStore(CERT_STORE_PROV_MEMORY)`), **không** kèm chuỗi chứng chỉ trung gian/gốc, rồi xuất store đó thành PFX.
   Chứng chỉ trung gian/gốc không thuộc P2-11.
2. **PFX nằm trong payload, base64** (`common::Blob`), **trần 32 KiB** byte PFX (base64 khoảng 43 KiB, dưới
   `MAX_SETTING_PAYLOAD` 64 KiB của ADR 0010). Vượt trần, khóa riêng không xuất được, hoặc xuất lỗi → payload không có
   dữ liệu, applier đích trả `Manual` (việc làm tay "nhập lại chứng chỉ từ nguồn gốc").
3. **Mật khẩu tạm** 32 byte ngẫu nhiên (`BCryptGenRandom`), sinh mới cho mỗi chứng chỉ, nằm **cùng payload** (base64).
   Lý do: gói chưa mã hóa tới P6-2, mật khẩu đi đường riêng trong cùng gói không bảo vệ thêm; P6-2 sẽ bảo vệ PFX và mật
   khẩu như mọi bí mật khác trong gói. Mật khẩu chỉ để thỏa API (PFX của Windows cần mật khẩu để giữ khóa riêng).
4. **Che bí mật theo ADR 0008**: payload của loại này có `Debug` viết tay (như `wifi.rs`): in tên/thumbprint/độ dài,
   không in PFX hay mật khẩu. Không log, không đưa vào thông báo, `ItemResult.message`, `ManualTask`. Bộ đệm PFX và mật
   khẩu được ghi đè bằng 0 sau khi dùng. Journal (`undo`) chỉ giữ thumbprint để xóa chứng chỉ khi hoàn tác, không giữ
   PFX hay mật khẩu. Điều kiện của ADR 0008 mục 6 (DACL journal trước khi gộp P2-11) giữ nguyên.
5. **Ngoại lệ hẹp của ADR 0010 "nội dung file luôn đi bằng luồng"**: chỉ cho dữ liệu **xuất từ API, không có file
   nguồn**, **≤ 32 KiB**. Dữ liệu có file nguồn vẫn đi bằng luồng, bất kể kích thước. Không đổi `SettingStream`,
   `validate`, schema; **không cần việc làn C** (không có luồng, không có staging).
6. **P2-13 Credential Manager (mục Generic)**: cùng nguyên tắc — bí mật (blob mật khẩu của `CredReadW`) nằm trong payload,
   `Debug` che (ADR 0008 mục 1, 4), cùng ngoại lệ ở điểm 5 (dữ liệu từ API, nhỏ: `CRED_MAX_CREDENTIAL_BLOB_SIZE` 2560
   byte). Không cần ADR riêng.

## Việc cài đặt

- **W** (P2-11): collector phiên user (store bộ nhớ chỉ chứng chỉ lá, mật khẩu `BCryptGenRandom`, `PFXExportCertStoreEx`,
  trần 32 KiB) và applier phiên user (`PFXImportCertStore` với mật khẩu, thêm vào `CurrentUser\My`, `undo` = thumbprint),
  `Debug` viết tay, xóa bộ đệm. Test: `Debug` payload không chứa PFX/mật khẩu giả; PFX > 32 KiB → `Manual`; khóa không xuất
  được → `Manual`; mật khẩu hai lần thu khác nhau; PFX xuất ra chỉ có một chứng chỉ; hoàn tác xóa đúng thumbprint.
- **M, C, T, U**: không có việc.

## Hệ quả

- Gói có PFX và mật khẩu dạng rõ tới P6-2; cảnh báo lưu gói (ADR 0008 mục 5) đã nói gói có thể chứa mật khẩu và token.
- Chứng chỉ có chuỗi riêng (CA nội bộ) phải cài chuỗi tay nếu máy đích chưa có; applier không tự tìm chuỗi.

## Phương án đã loại

- **B — PFX ra file tạm rồi đi bằng luồng (ADR 0010)**: phải ghi PFX chứa khóa riêng xuống đĩa máy nguồn (cần ACL, dọn,
  rủi ro sót file) và mở rộng `SettingStream.source` cho nguồn không phải file trong bản chụp; trong khi PFX của chứng
  chỉ lá chỉ vài KB. Không đáng.
- **C — người dùng tự nhập mật khẩu PFX**: chỉ có ý nghĩa khi gói được mã hóa hoặc mật khẩu đi kênh khác; thêm bước cho
  người dùng mà không bảo vệ thêm khi gói chưa mã hóa. Để P6-2 xem lại.
