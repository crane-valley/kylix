use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::{Algorithm, Error};

pub(super) const INTEGER: u8 = 0x02;
pub(super) const BIT_STRING: u8 = 0x03;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const OID: u8 = 0x06;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;
pub(super) const ATTRIBUTES: u8 = 0xa0;
pub(super) const SEED: u8 = 0x80;
pub(super) const PUBLIC_KEY: u8 = 0x81;

const ALGORITHM_LEN: usize = 13;

/// Borrows from the input, so parsing makes no copy of a secret.
pub(super) struct Reader<'a> {
    input: &'a [u8],
    short: Error,
}

impl<'a> Reader<'a> {
    /// Returns the contents of the SEQUENCE that `der` consists of.
    pub(super) fn document(der: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Self {
            input: der,
            short: Error::Truncated,
        };
        let inner = outer.nested(SEQUENCE)?;
        outer.finish()?;
        Ok(inner)
    }

    pub(super) fn contents(input: &'a [u8]) -> Self {
        Self {
            input,
            short: Error::MalformedDer,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    pub(super) fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.input.split_at_checked(len).ok_or(self.short)?;
        self.input = tail;
        Ok(head)
    }

    fn length(&mut self) -> Result<usize, Error> {
        let bytes = match self.take(1)? {
            [len @ 0..=0x7f] => return Ok(usize::from(*len)),
            [0x80] => return Err(Error::NonCanonicalDer),
            [0x81] => self.take(1)?,
            [0x82] => self.take(2)?,
            // Every key structure is shorter than 64 KiB.
            _ => return Err(Error::MalformedDer),
        };
        let len = bytes
            .iter()
            .fold(0, |len, byte| len << 8 | usize::from(*byte));
        if header_len(len) == 2 + bytes.len() {
            Ok(len)
        } else {
            Err(Error::NonCanonicalDer)
        }
    }

    pub(super) fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.input.first() == Some(&tag) {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn expect(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        if self.take(1)? != [tag] {
            return Err(Error::MalformedDer);
        }
        let len = self.length()?;
        self.take(len)
    }

    pub(super) fn nested(&mut self, tag: u8) -> Result<Self, Error> {
        self.expect(tag).map(Self::contents)
    }

    pub(super) fn algorithm(&mut self) -> Result<Algorithm, Error> {
        let mut identifier = self.nested(SEQUENCE)?;
        let algorithm =
            Algorithm::from_oid(identifier.expect(OID)?).ok_or(Error::UnknownAlgorithm)?;
        if identifier.is_empty() {
            Ok(algorithm)
        } else {
            Err(Error::UnexpectedParameters)
        }
    }
}

fn header_len(len: usize) -> usize {
    match len {
        0..=0x7f => 2,
        0x80..=0xff => 3,
        _ => 4,
    }
}

pub(super) fn tlv_len(len: usize) -> usize {
    header_len(len) + len
}

fn push_header(out: &mut Vec<u8>, tag: u8, len: usize) {
    let [.., high, low] = len.to_be_bytes();
    out.push(tag);
    match header_len(len) {
        2 => {}
        3 => out.push(0x81),
        _ => out.extend([0x82, high]),
    }
    out.push(low);
}

pub(super) fn push_tlv(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    push_header(out, tag, contents.len());
    out.extend_from_slice(contents);
}

fn push_algorithm(out: &mut Vec<u8>, algorithm: Algorithm) {
    push_header(out, SEQUENCE, ALGORITHM_LEN - 2);
    push_tlv(out, OID, &algorithm.oid_der());
}

pub(super) fn public_key_info(algorithm: Algorithm, key: &[u8]) -> Vec<u8> {
    let bits = 1 + key.len();
    let len = ALGORITHM_LEN + tlv_len(bits);
    let mut out = Vec::with_capacity(tlv_len(len));
    push_header(&mut out, SEQUENCE, len);
    push_algorithm(&mut out, algorithm);
    push_header(&mut out, BIT_STRING, bits);
    out.push(0);
    out.extend_from_slice(key);
    out
}

/// `inner_tag` wraps `key` in the private key CHOICE of ML-KEM and ML-DSA.
///
/// The buffer has its final size from the start: growing it would leave an
/// unwiped copy of the key in freed memory.
pub(super) fn private_key_info(
    algorithm: Algorithm,
    inner_tag: Option<u8>,
    key: &[u8],
) -> Zeroizing<Vec<u8>> {
    let inner = inner_tag.map_or(key.len(), |_| tlv_len(key.len()));
    let len = 3 + ALGORITHM_LEN + tlv_len(inner);
    let mut out = Zeroizing::new(Vec::with_capacity(tlv_len(len)));
    push_header(&mut out, SEQUENCE, len);
    push_tlv(&mut out, INTEGER, &[0]);
    push_algorithm(&mut out, algorithm);
    push_header(&mut out, OCTET_STRING, inner);
    match inner_tag {
        Some(tag) => push_tlv(&mut out, tag, key),
        None => out.extend_from_slice(key),
    }
    out
}
