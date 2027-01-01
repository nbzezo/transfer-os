# Test `#[ignore]` cần VM của lượt VM (docs/LUOT-VM.md, mục V-A3). Build-VmKit.ps1 dựng binary test, Invoke-VmTests.ps1
# chạy chúng trong VM, Test-Scripts.ps1 kiểm danh sách này khớp mã nguồn (tên hàm có thật và có #[ignore]; mọi test
# #[ignore] ghi "VM" hay "máy thật" đều có mặt ở Tests hoặc Manual; file dùng CARGO_MANIFEST_DIR/env! thì phải khai
# Fixtures).
#
# Trường của Tests:
#   Id       mã dòng kết quả (V-A3-xx)
#   Binary   binary test trong bộ chạy: '<kind>/<tên target>' theo cargo (lib/tos_win, test/scan_windows)
#   Name     đường dẫn test cho --exact
#   Source   file chứa test (tính từ gốc repo)
#   Env      biến môi trường → giá trị Invoke-VmTests dựng trong VM:
#              ProfileUser    tài khoản cục bộ mới, chưa có hồ sơ (xóa ở cuối lượt)
#              NewAccount     như trên, tài khoản thứ hai
#              CertThumbprint chứng chỉ tự ký có khóa xuất được trong CurrentUser\My (xóa ở cuối lượt)
#   Fixtures file của repo test đọc theo đường dẫn lúc biên dịch (CARGO_MANIFEST_DIR): chép vào VM đúng đường dẫn
#            của host; VM không có ổ đó thì test bị BỎ QUA, có ghi lý do
#   Network  cần Internet (winget); Invoke-VmTests -NoNetwork bỏ qua, có ghi lý do
#   Reopen   hỏng thì mở lại task nào
# Manual: test không chạy được qua PowerShell Direct; làm tay ở mục ghi trong Where.
@{
    Tests  = @(
        @{ Id = 'V-A3-01'; Binary = 'lib/tos_win'; Name = 'profile::tests::create_and_delete_profile_as_admin'
            Source = 'crates/tos-win/src/profile.rs'; Env = @{ TOS_TEST_PROFILE_USER = 'ProfileUser' }; Reopen = 'R-P1-15 (làn W)' }
        @{ Id = 'V-A3-02'; Binary = 'lib/tos_win'; Name = 'profile::tests::reads_other_users_hive_as_admin'
            Source = 'crates/tos-win/src/profile.rs'; Reopen = 'P1-3 (làn W, hive user khác)' }
        @{ Id = 'V-A3-03'; Binary = 'lib/tos_win'; Name = 'regkey::tests::other_unloaded_user_hive_collects'
            Source = 'crates/tos-win/src/regkey.rs'; Reopen = 'P4-3 (làn W)' }
        @{ Id = 'V-A3-04'; Binary = 'lib/tos_win'; Name = 'staging::tests::admin_staging_flow'
            Source = 'crates/tos-win/src/staging.rs'; Reopen = 'ADR 0018 (làn W, staging)' }
        @{ Id = 'V-A3-05'; Binary = 'lib/tos_win'; Name = 'settings::service::tests::creates_and_deletes_real_service'
            Source = 'crates/tos-win/src/settings/service.rs'; Reopen = 'P5-2 (làn W)' }
        @{ Id = 'V-A3-06'; Binary = 'lib/tos_win'; Name = 'settings::task::tests::real_task_register_activate_and_undo'
            Source = 'crates/tos-win/src/settings/task.rs'; Reopen = 'P5-3 (làn W)' }
        @{ Id = 'V-A3-07'; Binary = 'lib/tos_win'; Name = 'settings::certificate::tests::real_export_import_undo'
            Source = 'crates/tos-win/src/settings/certificate.rs'; Env = @{ TOS_VM_CERT_THUMBPRINT = 'CertThumbprint' }
            Reopen = 'P2-11 (làn W)' }
        @{ Id = 'V-A3-08'; Binary = 'lib/tos_win'; Name = 'settings::credential::tests::real_apply_and_undo_in_session'
            Source = 'crates/tos-win/src/settings/credential.rs'; Reopen = 'P2-13 (làn W)' }
        @{ Id = 'V-A3-09'; Binary = 'lib/tos_win'; Name = 'settings::drive::tests::real_map_and_undo'
            Source = 'crates/tos-win/src/settings/drive.rs'; Reopen = 'P2-3 (làn W)' }
        @{ Id = 'V-A3-10'; Binary = 'lib/tos_win'; Name = 'settings::vpn::tests::real_session_apply_and_undo'
            Source = 'crates/tos-win/src/settings/vpn.rs'; Reopen = 'P2-10 (làn W)' }
        @{ Id = 'V-A3-11'; Binary = 'lib/tos_core'; Name = 'win::tests::win_profiles_create_then_rollback_deletes'
            Source = 'crates/tos-core/src/win.rs'; Env = @{ TOS_TEST_NEW_ACCOUNT = 'NewAccount' }; Reopen = 'R-P1-15 (làn C)' }
        @{ Id = 'V-A3-12'; Binary = 'lib/tos_core'; Name = 'source::tests::vss_steps_reported'
            Source = 'crates/tos-core/src/source.rs'; Reopen = 'P4-12 (làn C)' }
        @{ Id = 'V-A3-13'; Binary = 'test/scan_windows'; Name = 'real_winget_export'
            Source = 'crates/tos-apps/tests/scan_windows.rs'; Fixtures = @('rules/excluded.json'); Network = $true
            Reopen = 'P4-1 (làn A)' }
        @{ Id = 'V-A3-14'; Binary = 'test/scan_windows'; Name = 'other_users_hives'
            Source = 'crates/tos-apps/tests/scan_windows.rs'; Fixtures = @('rules/excluded.json'); Reopen = 'P4-1 (làn A)' }
        @{ Id = 'V-A3-15'; Binary = 'lib/tos_win'; Name = 'settings::shortcut::tests::real_known_folders_apply_and_undo'
            Source = 'crates/tos-win/src/settings/shortcut.rs'; Reopen = 'P5-1 (làn W)' }
        @{ Id = 'V-A3-16'; Binary = 'lib/tos_win'; Name = 'settings::classes::tests::real_hklm_registration_32_and_64'
            Source = 'crates/tos-win/src/settings/classes.rs'; Reopen = 'P5-1 (làn W)' }
        @{ Id = 'V-A3-17'; Binary = 'lib/tos_core'; Name = 'source::tests::vm_prepare_builds_copy_whole_app'
            Source = 'crates/tos-core/src/source.rs'; Reopen = 'P5-1b (làn C)' }
        # V-A3-18: user đang đăng nhập (user chạy test, cần hive lớp đã nạp) đọc HKEY_USERS\<SID>_Classes. Trường hợp user
        # đã đăng xuất là test làm tay vm_user_classes_of_signed_out_user (Manual).
        @{ Id = 'V-A3-18'; Binary = 'lib/tos_win'; Name = 'settings::classes::tests::vm_user_classes_of_logged_in_user'
            Source = 'crates/tos-win/src/settings/classes.rs'; Reopen = 'P5-1b (làn C)' }
    )
    Manual = @(
        @{ Name = 'settings::printer::tests::connects_and_undoes_real_printer'; Source = 'crates/tos-win/src/settings/printer.rs'
            Why = 'cần máy in chia sẻ thật (TOS_VM_PRINTER=\\server\printer)'; Where = 'V-C5' }
        @{ Name = 'onedrive::tests::real_onedrive_summary'; Source = 'crates/tos-win/src/onedrive.rs'
            Why = 'cần OneDrive đã đăng nhập'; Where = 'V-C5' }
        @{ Name = 'pipe::tests::launches_agent_through_uac'; Source = 'crates/tos-win/src/pipe.rs'
            Why = 'cần người bấm "Có" ở UAC'; Where = 'V-A6' }
        @{ Name = 'user_task::tests::real_collect_in_this_session'; Source = 'apps/gui/src-tauri/src/user_task.rs'
            Why = 'cần phiên đăng nhập tương tác (PowerShell Direct không phải phiên đó)'; Where = 'V-A7' }
        @{ Name = 'launch::tests::gui_app_gets_wm_close'; Source = 'crates/tos-win/src/launch.rs'
            Why = 'cần phiên user tương tác không elevated (launch_check từ chối token admin)'; Where = 'V-A7' }
        @{ Name = 'launch::tests::public_launch_in_user_session'; Source = 'crates/tos-win/src/launch.rs'
            Why = 'cần phiên user tương tác không elevated (launch_check từ chối token admin)'; Where = 'V-A7' }
        @{ Name = 'settings::classes::tests::vm_user_classes_of_signed_out_user'; Source = 'crates/tos-win/src/settings/classes.rs'
            Why = 'cần admin (VSS) và tài khoản đã đăng nhập tương tác (không phải qua ssh) rồi đăng xuất (TOS_VM_SIGNED_OUT_USER=<tên>). Đọc được cả UsrClass.dat và NTUSER.DAT, xong không còn hive nạp hay bản chép (R-P5-17)'
            Where = 'máy thật (T14s)' }
        @{ Name = 'settings::env::tests::vm_env_applies_and_undoes_for_signed_out_user'; Source = 'crates/tos-win/src/settings/env.rs'
            Why = 'cần admin và tài khoản đã đăng nhập tương tác (không phải qua ssh) rồi đăng xuất (TOS_VM_SIGNED_OUT_USER=<tên>): áp, hoàn tác vào NTUSER.DAT thật (R-P5-17)'
            Where = 'máy thật (T14s)' }
    )
}
