use alloc::string::String;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use super::Error;

pub(super) const PUBLIC_KEY: &str = "PUBLIC KEY";
pub(super) const PRIVATE_KEY: &str = "PRIVATE KEY";

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";
const LINE_BYTES: usize = 48;

fn is_whitespace(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_whitespace(first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_whitespace(last) {
            break;
        }
        text = rest;
    }
    text
}

pub(super) fn is_pem(input: &[u8]) -> bool {
    trim(input).starts_with(BEGIN.as_bytes())
}

pub(super) fn encode(label: &str, der: &[u8]) -> String {
    let symbols = der.len().div_ceil(3) * 4;
    let armor = BEGIN.len() + END.len() + 2 * (label.len() + DASHES.len() + 1);
    let mut out = String::with_capacity(armor + symbols + der.len().div_ceil(LINE_BYTES));
    for part in [BEGIN, label, DASHES, "\n"] {
        out.push_str(part);
    }
    for line in der.chunks(LINE_BYTES) {
        for chunk in line.chunks(3) {
            let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
            let group = byte(0) << 16 | byte(1) << 8 | byte(2);
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    symbol(group >> (18 - 6 * i) & 0x3f)
                } else {
                    '='
                });
            }
        }
        out.push('\n');
    }
    for part in [END, label, DASHES, "\n"] {
        out.push_str(part);
    }
    out
}

/// Accepts exactly one block with nothing but whitespace around it.
pub(super) fn decode(label: &str, text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let block = trim(text)
        .strip_prefix(BEGIN.as_bytes())
        .ok_or(Error::InvalidPem)?;
    let label_len = block
        .windows(DASHES.len())
        .position(|window| window == DASHES.as_bytes())
        .ok_or(Error::InvalidPem)?;
    let (found, rest) = block.split_at(label_len);
    if found != label.as_bytes() {
        return Err(Error::UnexpectedPemLabel);
    }
    let body = rest
        .strip_prefix(DASHES.as_bytes())
        .and_then(|rest| rest.strip_suffix(DASHES.as_bytes()))
        .and_then(|rest| rest.strip_suffix(label.as_bytes()))
        .and_then(|rest| rest.strip_suffix(END.as_bytes()))
        .ok_or(Error::InvalidPem)?;
    if !body.first().is_some_and(is_whitespace) || !body.last().is_some_and(is_whitespace) {
        return Err(Error::InvalidPem);
    }
    decode_base64(body)
}

fn decode_base64(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(body.len().div_ceil(4) * 3));
    let (mut group, mut symbols, mut padding, mut invalid) = (0u32, 0usize, 0usize, 0i16);
    for byte in body {
        // `subtle` rather than `match`: the compiler may turn a match into range
        // tests, whose branches would tell letters from digits in a private key.
        let whitespace = [b' ', b'\t', b'\r', b'\n']
            .iter()
            .fold(Choice::from(0), |found, space| found | byte.ct_eq(space));
        if whitespace.into() {
            continue;
        }
        if byte.ct_eq(&b'=').into() {
            padding += 1;
            continue;
        }
        if padding != 0 {
            return Err(Error::InvalidPem);
        }
        let value = value(*byte);
        invalid |= value;
        group = group << 6 | u32::from(value as u16 & 0x3f);
        symbols += 1;
        if symbols % 4 == 0 {
            out.extend_from_slice(&group.to_be_bytes()[1..]);
            group = 0;
        }
    }
    let unused_bits = match (symbols % 4, padding) {
        (0, 0) => 0,
        (2, 2) => {
            out.push((group >> 4) as u8);
            group & 0xf
        }
        (3, 1) => {
            out.extend_from_slice(&(group >> 2).to_be_bytes()[2..]);
            group & 0x3
        }
        _ => return Err(Error::InvalidPem),
    };
    if invalid < 0 || unused_bits != 0 {
        return Err(Error::InvalidPem);
    }
    Ok(out)
}

/// Maps 6 bits to their base64 symbol without a branch or a table lookup.
fn symbol(value: u32) -> char {
    let value = value as i16;
    let mut offset = i16::from(b'A');
    offset += ((25 - value) >> 8) & 6;
    offset -= ((51 - value) >> 8) & 75;
    offset -= ((61 - value) >> 8) & 15;
    offset += ((62 - value) >> 8) & 3;
    char::from((value + offset) as u8)
}

/// Inverse of [`symbol`], again without a branch or a lookup; -1 for any other byte.
fn value(symbol: u8) -> i16 {
    let symbol = i16::from(symbol);
    let in_range = |first: u8, last: u8| {
        ((i16::from(first) - 1 - symbol) & (symbol - i16::from(last) - 1)) >> 8
    };
    let mut value = -1;
    value += in_range(b'A', b'Z') & (symbol - 64);
    value += in_range(b'a', b'z') & (symbol - 70);
    value += in_range(b'0', b'9') & (symbol + 5);
    value += in_range(b'+', b'+') & 63;
    value += in_range(b'/', b'/') & 64;
    value
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_maps_as_in_the_base64_alphabet() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (i, expected) in alphabet.iter().enumerate() {
            assert_eq!(symbol(i as u32), char::from(*expected));
        }
        for byte in 0..=u8::MAX {
            let index = alphabet.iter().position(|symbol| *symbol == byte);
            assert_eq!(value(byte), index.map_or(-1, |i| i as i16), "byte {byte}");
        }
    }

    #[test]
    fn output_has_its_final_size_from_the_start() {
        for len in 0..200 {
            let pem = encode(PRIVATE_KEY, &[0xa5; 200][..len]);
            assert_eq!(pem.len(), pem.capacity(), "length {len}");
            assert_eq!(*decode(PRIVATE_KEY, pem.as_bytes()).unwrap(), [0xa5; 200][..len]);
        }
    }
}
