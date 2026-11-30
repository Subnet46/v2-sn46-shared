//! Lowercase hex for the canonical JSON documents (snapshot, epoch summary). One spelling: upper
//! case and odd lengths are refused, so the canonical-bytes checks hold.

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for n in [b >> 4, b & 0x0f] {
            out.push(char::from(HEX.get(usize::from(n)).copied().unwrap_or(b'0')));
        }
    }
    debug_assert_eq!(out.len(), bytes.len().saturating_mul(2));
    out
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

pub(crate) fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let out: Option<Vec<u8>> =
        pairs.iter().map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?)).collect();
    debug_assert!(out.as_ref().is_none_or(|v| v.len() == pairs.len()));
    out
}

pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex_vec(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_spelling() {
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
        assert_eq!(unhex::<2>("0aff"), Some([0x0a, 0xff]));
        assert_eq!(unhex_vec("0AFF"), None);
        assert_eq!(unhex_vec("0af"), None);
        assert_eq!(unhex::<3>("0aff"), None);
    }
}
