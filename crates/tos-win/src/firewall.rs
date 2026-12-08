//! Luật tường lửa tạm cho cổng nhận (COM `INetFwPolicy2`, Phụ lục A.7). Cần admin.
//!
//! COM chạy trên một luồng MTA ngắn hạn của riêng mỗi lệnh, không đụng trạng thái COM của luồng gọi.

use std::thread;

use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::core::BSTR;

use crate::vss::ComGuard;
use crate::{Ctx, Result, WinError};

const GROUP: &str = "Transfer OS";

/// Luật "cho phép TCP vào cổng X" của exe đang chạy, mọi hồ sơ mạng. Drop = gỡ luật
/// (kể cả khi lệnh nhận lỗi giữa chừng). Tiến trình bị giết thì luật còn lại; lần tạo sau cùng
/// tên sẽ gỡ nó trước.
pub struct InboundRule {
    name: String,
}

impl InboundRule {
    pub fn allow_tcp(port: u16) -> Result<Self> {
        let name = format!("{GROUP} - nhận dữ liệu (TCP {port})");
        let exe = std::env::current_exe().ctx("đường dẫn chương trình")?;
        let exe = exe.to_string_lossy().into_owned();
        let n = name.clone();
        with_rules(move |rules| {
            remove_all(rules, &n);
            // SAFETY: COM calls on an initialized MTA thread; BSTRs live across each call.
            unsafe {
                let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                    .ctx("tạo luật tường lửa")?;
                rule.SetName(&BSTR::from(n.as_str())).ctx("đặt tên luật")?;
                rule.SetGrouping(&BSTR::from(GROUP)).ctx("đặt nhóm luật")?;
                rule.SetApplicationName(&BSTR::from(exe.as_str()))
                    .ctx("đặt chương trình")?;
                rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)
                    .ctx("đặt giao thức")?;
                rule.SetLocalPorts(&BSTR::from(port.to_string().as_str()))
                    .ctx("đặt cổng")?;
                rule.SetDirection(NET_FW_RULE_DIR_IN).ctx("đặt chiều")?;
                rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                    .ctx("đặt hồ sơ mạng")?;
                rule.SetAction(NET_FW_ACTION_ALLOW).ctx("đặt hành động")?;
                rule.SetEnabled(VARIANT_TRUE).ctx("bật luật")?;
                rules.Add(&rule).ctx("thêm luật tường lửa")
            }
        })?;
        Ok(Self { name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for InboundRule {
    fn drop(&mut self) {
        let name = self.name.clone();
        if let Err(e) = with_rules(move |rules| {
            remove_all(rules, &name);
            Ok(())
        }) {
            eprintln!("Không gỡ được luật tường lửa \"{}\": {e}", self.name);
        }
    }
}

/// Có luật bật tên `name` không.
pub fn rule_enabled(name: &str) -> Result<bool> {
    let name = name.to_string();
    with_rules(move |rules| {
        // SAFETY: COM call on an initialized MTA thread.
        Ok(unsafe { rules.Item(&BSTR::from(name.as_str())) }
            .and_then(|r| unsafe { r.Enabled() })
            .is_ok_and(|e| e != VARIANT_FALSE))
    })
}

/// Tên luật không duy nhất trong tường lửa: gỡ tới khi không còn (giới hạn để không lặp mãi).
fn remove_all(rules: &INetFwRules, name: &str) {
    let b = BSTR::from(name);
    for _ in 0..16 {
        // SAFETY: COM calls on an initialized MTA thread; `b` lives across both calls.
        let exists = unsafe { rules.Item(&b) }.is_ok();
        if !exists || unsafe { rules.Remove(&b) }.is_err() {
            break;
        }
    }
}

fn with_rules<T: Send>(f: impl FnOnce(&INetFwRules) -> Result<T> + Send) -> Result<T> {
    thread::scope(|s| {
        s.spawn(|| {
            let _com = ComGuard::mta()?;
            // SAFETY: COM initialized on this thread by `_com`, which outlives the objects.
            let rules = unsafe {
                let policy: INetFwPolicy2 =
                    CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                        .ctx("mở tường lửa Windows")?;
                policy.Rules().ctx("đọc luật tường lửa")?
            };
            f(&rules)
        })
        .join()
        .unwrap_or_else(|_| Err(WinError::Invalid("luồng tường lửa dừng bất thường".into())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cần admin: thêm luật rồi drop phải gỡ; lỗi giữa chừng (panic trong phạm vi) cũng gỡ.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored firewall_`
    #[test]
    #[ignore = "cần quyền Administrator (sửa tường lửa)"]
    fn firewall_rule_is_removed_on_drop() {
        let rule = InboundRule::allow_tcp(47999).unwrap();
        let name = rule.name().to_string();
        assert!(rule_enabled(&name).unwrap());
        // Tạo lại cùng cổng (như sau khi tiến trình bị giết): không nhân đôi.
        let again = InboundRule::allow_tcp(47999).unwrap();
        drop(rule);
        assert!(!rule_enabled(&name).unwrap());
        std::mem::forget(again);
        let r = std::panic::catch_unwind(|| {
            let _r = InboundRule::allow_tcp(47999).unwrap();
            assert!(rule_enabled(&name).unwrap());
            panic!("giả lập lỗi khi đang nhận");
        });
        assert!(r.is_err());
        assert!(!rule_enabled(&name).unwrap());
    }
}
