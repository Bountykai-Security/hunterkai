//! Content hashing. Every hash is taken over LF-normalised bytes, so the same commit gives the
//! same hashes and ids on Windows (autocrlf) and Linux.

use std::borrow::Cow;

/// Replace CRLF and lone CR with LF. Borrows when no change is needed.
pub fn lf_normalize(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\r') {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' {
            out.push(b'\n');
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 1;
            }
        } else {
            out.push(b);
        }
        i += 1;
    }
    Cow::Owned(out)
}

/// BLAKE3 of the LF-normalised content, as 64 hex characters.
pub fn content_hash(bytes: &[u8]) -> String {
    blake3::hash(&lf_normalize(bytes)).to_hex().to_string()
}

/// A short (16 hex characters) BLAKE3 digest of arbitrary data, for ids and signatures.
pub fn short_hash(data: &[u8]) -> String {
    let h = blake3::hash(data);
    h.to_hex()[..16].to_string()
}

/// Hash a list of fields without ambiguity: each field is length-prefixed.
pub fn hash_fields(fields: &[&str]) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    for f in fields {
        h.update(&(f.len() as u64).to_le_bytes());
        h.update(f.as_bytes());
    }
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_and_lf_hash_alike() {
        assert_eq!(content_hash(b"a\r\nb\r\n"), content_hash(b"a\nb\n"));
        assert_eq!(content_hash(b"a\rb"), content_hash(b"a\nb"));
        assert_ne!(content_hash(b"a\nb"), content_hash(b"a\n\nb"));
        assert!(matches!(lf_normalize(b"plain\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn fields_are_unambiguous() {
        assert_ne!(hash_fields(&["ab", "c"]), hash_fields(&["a", "bc"]));
    }
}
