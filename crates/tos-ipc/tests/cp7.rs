//! CP-7 (ADR 0018 mục 9): mã lỗi khi thư mục dữ liệu không đạt mẫu chỉ admin.

use tos_ipc::{ErrorCode, PROTOCOL_VERSION};

#[test]
fn data_dir_untrusted_code() {
    let code = ErrorCode::DataDirUntrusted;
    assert_eq!(serde_json::to_value(code).unwrap(), "data_dir_untrusted");
    assert_eq!(
        serde_json::from_value::<ErrorCode>("data_dir_untrusted".into()).unwrap(),
        code
    );
}

#[test]
fn protocol_version_unchanged() {
    // GUI và agent đi cùng gói: thêm mã lỗi không tăng phiên bản pipe (như ADR 0016).
    assert_eq!(PROTOCOL_VERSION, 1);
}
