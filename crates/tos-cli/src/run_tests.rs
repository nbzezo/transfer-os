use super::*;

#[test]
fn declined_question_when_unattended_is_exit_10() {
    let e = needs_human(
        fail(EXIT_DECLINED, "đã hủy; chưa thay đổi gì trên máy này"),
        true,
    );
    assert_eq!(exit_code(&e), EXIT_NEEDS_HUMAN);
    assert_eq!(
        format!("{e:#}"),
        "tos-cli cần hỏi người dùng nhưng đang chạy tự động nên đã dừng; chưa thay đổi gì trên \
         máy này. Muốn trả lời câu hỏi thì chạy lại bằng tay (bỏ --non-interactive và \
         unattended = true).\nLý do: đã hủy; chưa thay đổi gì trên máy này",
        "lời khuyên tách khỏi lý do gốc"
    );
    // Có người trả lời "không": vẫn là 5.
    let e = needs_human(fail(EXIT_DECLINED, "đã hủy"), false);
    assert_eq!(exit_code(&e), EXIT_DECLINED);
    // Lỗi khác giữ nguyên mã.
    let e = needs_human(fail(crate::EXIT_BLOCKED, "kiểm tra trước không đạt"), true);
    assert_eq!(exit_code(&e), crate::EXIT_BLOCKED);
}
