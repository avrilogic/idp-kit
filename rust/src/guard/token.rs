//! How a key of idp is written: `idpk_<id>_<secret><check>`
//! (`specs/006-machines-and-agents/contracts/http.md` in `jean/idp`).

/// What a text is good for. One is never taken for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sort {
    /// Made by hand.
    Key,
    /// What an app that connected itself brings.
    Access,
    /// What it fetches the next one with. It is good at idp alone.
    Refresh,
}

const SORTS: [(&str, Sort); 3] = [
    ("idpk", Sort::Key),
    ("idpa", Sort::Access),
    ("idpr", Sort::Refresh),
];

/// Hex digits of the id.
const ID: usize = 32;
/// 32 bytes, five bits to a letter.
const SECRET: usize = 52;
/// The four bytes of the sum.
const CHECK: usize = 7;
const LENGTH: usize = 4 + 1 + ID + 1 + SECRET + CHECK;

/// CRC-32 as in zip.
fn crc32(bytes: &[u8]) -> u32 {
    let bit = |sum: u32, _| (sum >> 1) ^ (0xEDB8_8320 & (sum & 1).wrapping_neg());
    let byte = |sum: u32, byte: &u8| (0..8).fold(sum ^ u32::from(*byte), bit);
    !bytes.iter().fold(!0, byte)
}

/// As in RFC 4648, with small letters and without `=`.
fn base32(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bit = |at: usize| bytes.get(at / 8).map_or(0, |b| (b >> (7 - at % 8)) & 1);
    let letter = |at: usize| (at..at + 5).fold(0, |n, at| n << 1 | usize::from(bit(at)));
    let all = (0..bytes.len() * 8).step_by(5);
    all.map(|at| char::from(LETTERS[letter(at)])).collect()
}

fn sum(text: &str) -> String {
    base32(&crc32(text.as_bytes()).to_be_bytes())
}

fn sort(text: &str) -> Option<Sort> {
    let (name, _) = text.split_once('_')?;
    let known = SORTS.iter().find(|(known, _)| *known == name);
    known.map(|(_, sort)| *sort)
}

/// Whether a text begins like one of these. If not, it is somebody else's.
pub(crate) fn claims(text: &str) -> bool {
    sort(text).is_some()
}

/// What it is, and of which key. None: idp never wrote this.
pub(crate) fn read(text: &str) -> Option<(Sort, &str)> {
    if text.len() != LENGTH || !text.is_ascii() || text.as_bytes()[5 + ID] != b'_' {
        return None;
    }
    let id = &text[5..5 + ID];
    let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let (rest, check) = text.split_at(LENGTH - CHECK);
    (id.bytes().all(digit) && sum(rest) == check).then_some((sort(text)?, id))
}

/// For the idp of the tests.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn write(sort: Sort, id: &str, secret: &[u8; 32]) -> String {
    let name = SORTS.iter().find(|(_, one)| *one == sort);
    let name = name.map_or("", |(name, _)| *name);
    let text = format!("{name}_{id}_{}", base32(secret));
    let sum = sum(&text);
    text + &sum
}

#[cfg(test)]
mod tests {
    use super::*;

    const OF: &str = "0193b2c4d5e67f8091a2b3c4d5e6f701";

    /// RFC 4648, 10, and the check value of CRC-32/ISO-HDLC.
    #[test]
    fn as_others_write_it() {
        assert_eq!(base32(b"foob"), "mzxw6yq");
        assert_eq!(base32(b"fooba"), "mzxw6ytb");
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn what_is_written_is_read() {
        for (_, sort) in SORTS {
            assert_eq!(read(&write(sort, OF, &[7; 32])), Some((sort, OF)));
        }
        let text = write(Sort::Key, OF, &[7; 32]);
        for bad in [
            "",
            "idpk_",
            &text[1..],
            &text[..96],
            &format!("{text}a"),
            &text.replacen("idpk", "idpr", 1),
            &text.to_uppercase(),
            &text.replacen("0193", "0194", 1),
            &write(Sort::Key, &OF.to_uppercase(), &[7; 32]),
            &format!("{}a", "é".repeat(48)),
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
