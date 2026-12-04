//! Custom X.509 extensions carried by node certificates.
//!
//! All extensions are **non-critical**: `rustls-webpki` and most verifiers
//! reject certificates with unknown *critical* extensions, so we verify the
//! chain normally and interpret these ourselves.
//!
//! The mesh IP is *not* a custom extension: it lives in the standard
//! `subjectAltName` as an `iPAddress` entry.

use crate::{Error, Result};

/// Private OID arc for orbitae extensions.
///
/// TODO: replace `99999` with your own IANA Private Enterprise Number
/// (free to request at <https://www.iana.org/assignments/enterprise-numbers/>).
/// `99999` is a placeholder and is not registered to this project.
pub const ARC: [u64; 7] = [1, 3, 6, 1, 4, 1, 99999];

/// `ARC.1.1`: the node's X25519 WireGuard public key (DER OCTET STRING, 32 bytes).
pub const OID_WG_PUBKEY: [u64; 9] = [1, 3, 6, 1, 4, 1, 99999, 1, 1];
/// `ARC.1.2`: comma-separated roles (DER UTF8String), e.g. `lighthouse,k8s-server`.
pub const OID_ROLES: [u64; 9] = [1, 3, 6, 1, 4, 1, 99999, 1, 2];

/// Dotted form, for matching against parsed certificates.
pub fn dotted(oid: &[u64]) -> String {
    oid.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

const TAG_OCTET_STRING: u8 = 0x04;
const TAG_UTF8_STRING: u8 = 0x0c;

fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => {
            let n = u16::try_from(n).expect("extension value under 64 KiB");
            out.push(0x82);
            out.extend(n.to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

fn decode_tlv(expected_tag: u8, der: &[u8], name: &'static str) -> Result<Vec<u8>> {
    let bad = || Error::MalformedExtension(name);
    let (&tag, rest) = der.split_first().ok_or_else(bad)?;
    if tag != expected_tag {
        return Err(bad());
    }
    let (&first, rest) = rest.split_first().ok_or_else(bad)?;
    let (len, rest) = match first {
        n @ 0..=0x7f => (n as usize, rest),
        0x81 => {
            let (&n, rest) = rest.split_first().ok_or_else(bad)?;
            (n as usize, rest)
        }
        0x82 if rest.len() >= 2 => (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..]),
        _ => return Err(bad()),
    };
    if rest.len() != len {
        return Err(bad());
    }
    Ok(rest.to_vec())
}

pub fn encode_wg_pubkey(key: &[u8; 32]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, key)
}

pub fn decode_wg_pubkey(der: &[u8]) -> Result<[u8; 32]> {
    decode_tlv(TAG_OCTET_STRING, der, "wg-pubkey")?
        .try_into()
        .map_err(|_| Error::MalformedExtension("wg-pubkey"))
}

pub fn encode_roles(roles: &str) -> Vec<u8> {
    encode_tlv(TAG_UTF8_STRING, roles.as_bytes())
}

pub fn decode_roles(der: &[u8]) -> Result<String> {
    String::from_utf8(decode_tlv(TAG_UTF8_STRING, der, "roles")?)
        .map_err(|_| Error::MalformedExtension("roles"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wg_pubkey_roundtrip() {
        let key = [7u8; 32];
        assert_eq!(decode_wg_pubkey(&encode_wg_pubkey(&key)).unwrap(), key);
    }

    #[test]
    fn roles_roundtrip_long() {
        let roles = "x".repeat(300);
        assert_eq!(decode_roles(&encode_roles(&roles)).unwrap(), roles);
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut der = encode_roles("worker");
        der.push(0);
        assert!(decode_roles(&der).is_err());
    }
}
