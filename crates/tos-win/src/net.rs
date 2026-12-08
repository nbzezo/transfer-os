//! Card mạng (`GetAdaptersAddresses`): loại card, tốc độ, địa chỉ — để in địa chỉ cho máy gửi
//! và ưu tiên cáp USB/Thunderbolt nối thẳng (Phụ lục A.7, P1-6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

use crate::{Result, WinError};

/// Lớp thiết bị mạng (GUID_DEVCLASS_NET); `<lớp>\<card>\Connection\PnPInstanceId` cho biết bus.
const NET_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    /// Card mạng qua USB (cáp USB bridge, USB-LAN).
    UsbNet,
    /// Mạng Thunderbolt/USB4 nối thẳng.
    Thunderbolt,
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Adapter {
    /// Tên người dùng thấy ("Ethernet", "Wi-Fi"...).
    pub name: String,
    pub kind: AdapterKind,
    pub up: bool,
    /// Tốc độ gửi, bit/giây.
    pub link_bps: u64,
    /// (địa chỉ, độ dài tiền tố); bỏ IPv6 link-local (cần scope, khó gõ tay).
    pub addrs: Vec<(IpAddr, u8)>,
}

impl Adapter {
    /// Cáp nối thẳng hai máy: ưu tiên dùng.
    pub fn is_direct_cable(&self) -> bool {
        matches!(self.kind, AdapterKind::UsbNet | AdapterKind::Thunderbolt)
    }
}

/// Mọi card trừ loopback, theo thứ tự Windows trả về.
pub fn adapters() -> Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let buf = loop {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: buffer of `size` bytes, 8-byte aligned; `size` is in/out.
        let r = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut size,
            )
        };
        match r {
            r if r == NO_ERROR.0 => break buf,
            r if r == ERROR_BUFFER_OVERFLOW.0 => continue, // `size` đã được cập nhật
            r => {
                return Err(WinError::Invalid(format!("GetAdaptersAddresses lỗi {r}")));
            }
        }
    };
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        // SAFETY: `p` walks the linked list inside `buf`, which outlives this loop.
        let a = unsafe { &*p };
        p = a.Next;
        if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        // SAFETY: NUL-terminated strings inside `buf` (or null, handled by `to_string`).
        let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_default();
        // SAFETY: as above, ANSI GUID string of the adapter.
        let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
        let mut addrs = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: unicast list inside `buf`.
            let ua = unsafe { &*u };
            u = ua.Next;
            // SAFETY: lpSockaddr points to `iSockaddrLength` bytes inside `buf`.
            let raw = unsafe {
                std::slice::from_raw_parts(
                    ua.Address.lpSockaddr as *const u8,
                    ua.Address.iSockaddrLength.max(0) as usize,
                )
            };
            if let Some(ip) = sockaddr_ip(raw)
                && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
            {
                addrs.push((ip, ua.OnLinkPrefixLength));
            }
        }
        out.push(Adapter {
            name,
            kind: kind(a.IfType, pnp_instance(&guid).as_deref()),
            up: a.OperStatus == IfOperStatusUp,
            link_bps: a.TransmitLinkSpeed,
            addrs,
        });
    }
    Ok(out)
}

/// `SOCKADDR_IN` / `SOCKADDR_IN6` → địa chỉ (đọc theo byte, kiểm độ dài).
fn sockaddr_ip(raw: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes(raw.get(..2)?.try_into().ok()?);
    match family {
        AF_INET => {
            let b: [u8; 4] = raw.get(4..8)?.try_into().ok()?;
            Some(Ipv4Addr::from(b).into())
        }
        AF_INET6 => {
            let b: [u8; 16] = raw.get(8..24)?.try_into().ok()?;
            Some(Ipv6Addr::from(b).into())
        }
        _ => None,
    }
}

fn pnp_instance(guid: &str) -> Option<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{NET_CLASS}\{guid}\Connection"), KEY_READ)
        .and_then(|k| k.get_value("PnPInstanceId"))
        .ok()
}

/// Bus lấy từ tiền tố mã thiết bị PnP (`USB\VID_…`), không dịch theo ngôn ngữ.
// shortcut: tiền tố Thunderbolt/USB4 đoán theo tên enumerator thường gặp; kiểm trên cáp thật ở
// P1-12 và thêm tiền tố nếu thiếu.
fn kind(if_type: u32, pnp: Option<&str>) -> AdapterKind {
    let bus = pnp
        .and_then(|p| p.split('\\').next())
        .unwrap_or_default()
        .to_ascii_uppercase();
    match bus.as_str() {
        "USB4" | "THUNDERBOLT" | "TBT" => AdapterKind::Thunderbolt,
        "USB" => AdapterKind::UsbNet,
        _ if if_type == IF_TYPE_IEEE80211 => AdapterKind::Wifi,
        _ if if_type == IF_TYPE_ETHERNET_CSMACD => AdapterKind::Ethernet,
        _ => AdapterKind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_adapters_without_loopback() {
        let list = adapters().unwrap();
        assert!(
            list.iter()
                .flat_map(|a| &a.addrs)
                .all(|(ip, _)| !ip.is_loopback()),
            "{list:?}"
        );
        assert_eq!(
            kind(6, Some(r"USB\VID_0B95&PID_1790\1")),
            AdapterKind::UsbNet
        );
        assert_eq!(kind(6, Some(r"PCI\VEN_8086")), AdapterKind::Ethernet);
        assert_eq!(kind(71, None), AdapterKind::Wifi);
        let v4 = [2, 0, 0, 0, 192, 168, 1, 7, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(sockaddr_ip(&v4), Some(IpAddr::from([192, 168, 1, 7])));
        assert_eq!(sockaddr_ip(&v4[..6]), None);
    }
}
