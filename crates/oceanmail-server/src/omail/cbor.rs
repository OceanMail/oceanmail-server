//! Deterministic CBOR (RFC 8949 section 4.2.1), the part OMail objects use:
//! unsigned integers, byte and text strings, arrays and maps with text keys.
//!
//! Lengths are definite, every number is in its shortest form, and map keys
//! are sorted by their encoded bytes. [`Reader`] refuses everything else, so
//! what it accepts encodes back to the same bytes.

use super::FormatError;

const UINT: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    let be = n.to_be_bytes();
    match n {
        0..24 => out.push(m | be[7]),
        24..=0xff => out.extend([m | 24, be[7]]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend(&be[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend(&be[4..]);
        }
        _ => {
            out.push(m | 27);
            out.extend(be);
        }
    }
}

pub fn uint(out: &mut Vec<u8>, n: u64) {
    head(out, UINT, n);
}

pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, BYTES, b.len() as u64);
    out.extend(b);
}

pub fn text(out: &mut Vec<u8>, s: &str) {
    head(out, TEXT, s.len() as u64);
    out.extend(s.as_bytes());
}

pub fn array(out: &mut Vec<u8>, len: usize) {
    head(out, ARRAY, len as u64);
}

/// One encoded item on its own, for [`map`].
pub fn item(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut v = Vec::new();
    f(&mut v);
    v
}

/// A map of keys and encoded values.
pub fn map(out: &mut Vec<u8>, entries: Vec<(&str, Vec<u8>)>) {
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = entries
        .into_iter()
        .map(|(k, v)| (item(|o| text(o, k)), v))
        .collect();
    entries.sort();
    head(out, MAP, entries.len() as u64);
    for (k, v) in entries {
        out.extend(k);
        out.extend(v);
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// How many bytes were read.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Nothing may follow.
    pub fn end(&self) -> Result<(), FormatError> {
        if self.left() > 0 {
            return Err(FormatError::TrailingBytes);
        }
        Ok(())
    }

    fn left(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        if n > self.left() {
            return Err(FormatError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn expect(&mut self, major: u8, at: &'static str) -> Result<u64, FormatError> {
        let b = self.take(1)?[0];
        if b >> 5 != major {
            return Err(FormatError::WrongType(at));
        }
        let info = b & 0x1f;
        let (len, least) = match info {
            0..24 => return Ok(info.into()),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            // 31 is an indefinite length, the others are reserved.
            _ => return Err(FormatError::NotDeterministic(at)),
        };
        let n = self
            .take(len)?
            .iter()
            .fold(0u64, |n, b| n << 8 | u64::from(*b));
        if n < least {
            return Err(FormatError::NotDeterministic(at));
        }
        Ok(n)
    }

    /// A count of things that each take at least `min` bytes: one that the
    /// bytes left cannot hold is refused before anything is reserved for it.
    fn count(&mut self, major: u8, at: &'static str, min: usize) -> Result<usize, FormatError> {
        let n = self.expect(major, at)?;
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.left() / min)
            .ok_or(FormatError::Truncated)
    }

    pub fn uint(&mut self, at: &'static str) -> Result<u64, FormatError> {
        self.expect(UINT, at)
    }

    pub fn bytes(&mut self, at: &'static str) -> Result<&'a [u8], FormatError> {
        let n = self.count(BYTES, at, 1)?;
        self.take(n)
    }

    /// A byte string of exactly `N` bytes.
    pub fn fixed<const N: usize>(&mut self, at: &'static str) -> Result<[u8; N], FormatError> {
        self.bytes(at)?
            .try_into()
            .map_err(|_| FormatError::BadValue(at))
    }

    pub fn text(&mut self, at: &'static str) -> Result<&'a str, FormatError> {
        let n = self.count(TEXT, at, 1)?;
        str::from_utf8(self.take(n)?).map_err(|_| FormatError::BadValue(at))
    }

    /// An array whose items each take at least `min` bytes.
    pub fn array(&mut self, at: &'static str, min: usize) -> Result<usize, FormatError> {
        self.count(ARRAY, at, min)
    }

    /// An array of exactly `len` items.
    pub fn array_of(&mut self, at: &'static str, len: usize) -> Result<(), FormatError> {
        if self.array(at, 1)? != len {
            return Err(FormatError::BadValue(at));
        }
        Ok(())
    }

    /// Reads a map. `field` gets each key and reads its value, and returns
    /// false for a key it does not know.
    pub fn map(
        &mut self,
        at: &'static str,
        mut field: impl FnMut(&'a str, &mut Self) -> Result<bool, FormatError>,
    ) -> Result<(), FormatError> {
        let n = self.count(MAP, at, 2)?;
        let mut last: &[u8] = &[];
        for _ in 0..n {
            let start = self.pos;
            let key = self.text(at)?;
            let encoded = &self.buf[start..self.pos];
            // Sorted, and so none twice.
            if last >= encoded {
                return Err(FormatError::NotDeterministic(at));
            }
            last = encoded;
            if !field(key, self)? {
                return Err(FormatError::UnknownKey(at));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_take_their_shortest_form() {
        for (n, len) in [
            (0, 1),
            (23, 1),
            (24, 2),
            (255, 2),
            (256, 3),
            (65_535, 3),
            (65_536, 5),
            (u64::from(u32::MAX), 5),
            (u64::from(u32::MAX) + 1, 9),
            (u64::MAX, 9),
        ] {
            let b = item(|o| uint(o, n));
            assert_eq!(b.len(), len, "{n}");
            assert_eq!(Reader::new(&b).uint("n"), Ok(n));
        }
        for long in [
            &[0x18, 23][..],
            &[0x19, 0, 255],
            &[0x1a, 0, 0, 255, 255],
            &[0x1b, 0, 0, 0, 0, 255, 255, 255, 255],
            &[0x1f],
        ] {
            assert_eq!(
                Reader::new(long).uint("n"),
                Err(FormatError::NotDeterministic("n"))
            );
        }
    }

    #[test]
    fn a_count_is_only_a_claim() {
        // An array of 2^32 - 1 items and a string of 2^64 - 1 bytes.
        assert_eq!(
            Reader::new(&[0x9a, 0xff, 0xff, 0xff, 0xff]).array("a", 1),
            Err(FormatError::Truncated)
        );
        let long = [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(Reader::new(&long).bytes("b"), Err(FormatError::Truncated));
    }

    #[test]
    fn map_keys_are_sorted_and_known() {
        let read = |b: &[u8]| {
            let mut seen = Vec::new();
            Reader::new(b)
                .map("m", |k, r| {
                    seen.push((k.to_owned(), r.uint("v")?));
                    Ok(k != "x")
                })
                .map(|()| seen)
        };
        let mut b = Vec::new();
        map(
            &mut b,
            vec![("bb", vec![1]), ("c", vec![2]), ("a", vec![3])],
        );
        let want = [("a", 3), ("c", 2), ("bb", 1)].map(|(k, v)| (k.to_owned(), v));
        assert_eq!(read(&b).unwrap(), want);
        let bad = FormatError::NotDeterministic("m");
        assert_eq!(read(b"\xa2\x61b\x01\x61a\x01"), Err(bad.clone()));
        assert_eq!(read(b"\xa2\x61a\x01\x61a\x01"), Err(bad));
        assert_eq!(read(b"\xa1\x61x\x01"), Err(FormatError::UnknownKey("m")));
    }
}
