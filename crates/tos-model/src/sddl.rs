use std::collections::BTreeMap;

use crate::Sid;

/// Thay SID nguồn → SID đích trong chuỗi SDDL, chỉ khớp **nguyên SID**:
/// `...-1001` không được khớp vào `...-10010`. SID trong SDDL đứng sau `O:`, `G:` hoặc `;`
/// (trường cuối của ACE) và kết thúc ở ký tự đầu tiên không phải chữ số hoặc `-`.
pub fn remap_sddl(sddl: &str, map: &BTreeMap<Sid, Sid>) -> String {
    let bytes = sddl.as_bytes();
    let mut out = String::with_capacity(sddl.len());
    let mut i = 0;
    while i < bytes.len() {
        let after_delim = i > 0 && matches!(bytes[i - 1], b':' | b';');
        if after_delim && sddl[i..].starts_with("S-1-") {
            let len = sddl[i + 2..]
                .bytes()
                .take_while(|b| b.is_ascii_digit() || *b == b'-')
                .count()
                + 2;
            let token = &sddl[i..i + len];
            match map.get(&Sid(token.to_string())) {
                Some(new) => out.push_str(&new.0),
                None => out.push_str(token),
            }
            i += len;
        } else {
            let ch = sddl[i..]
                .chars()
                .next()
                .expect("i nằm trên ranh giới ký tự");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_whole_sids_only() {
        let map = BTreeMap::from([(
            Sid("S-1-5-21-1-2-3-1001".into()),
            Sid("S-1-5-21-9-8-7-1002".into()),
        )]);
        let sddl = "O:S-1-5-21-1-2-3-1001G:S-1-5-21-1-2-3-1001D:(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;S-1-5-21-1-2-3-10010)(A;;FA;;;SY)";
        assert_eq!(
            remap_sddl(sddl, &map),
            "O:S-1-5-21-9-8-7-1002G:S-1-5-21-9-8-7-1002D:(A;OICI;FA;;;S-1-5-21-9-8-7-1002)(A;;FA;;;S-1-5-21-1-2-3-10010)(A;;FA;;;SY)"
        );
    }

    #[test]
    fn untouched_without_match() {
        let sddl = "O:BAG:SYD:P(A;;FA;;;BA)";
        assert_eq!(remap_sddl(sddl, &BTreeMap::new()), sddl);
    }
}
