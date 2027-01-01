//! OMail objects, format 0.1 (PROPOSED, oceanmail-project
//! `docs/specifications/omail-object.md`): what the Wharf must read and write
//! of them. Lab only.
//!
//! An object is the deterministic CBOR array `[version, kind, outer, sealed]`.
//! `outer` is clear: the band, the class and where the object goes. The rest
//! is sealed to the keys that may read it, and signed ([`seal`]).
//!
//! The Wharf opens `mail` objects that Stations push, and writes `receipt`
//! objects. This is its own code, not the Station's: the Server does not
//! depend on Station or OCP crates (ADR-025). The Station's published test
//! vectors (`testdata/`) keep the two the same.

pub mod cbor;
pub mod seal;

use cbor::{Reader, item};

/// Longest Grid name: a DNS name.
const MAX_GRID_NAME: usize = 253;
/// Largest message in a `mail` object, decompressed.
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Largest `receipt` object.
pub const MAX_RECEIPT_BYTES: usize = 1024;
/// What the xz decoder may use. The largest preset needs about 65 MiB.
const XZ_MEMLIMIT: u64 = 96 * 1024 * 1024;

/// Why bytes are not an object of this format. Carries no content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("the object ends too early")]
    Truncated,
    #[error("bytes after the object")]
    TrailingBytes,
    #[error("{0}: wrong type")]
    WrongType(&'static str),
    #[error("{0}: not deterministic CBOR")]
    NotDeterministic(&'static str),
    #[error("{0}: unknown key")]
    UnknownKey(&'static str),
    #[error("{0}: missing")]
    Missing(&'static str),
    #[error("{0}: not a value this format allows")]
    BadValue(&'static str),
    #[error("not format version 0.1")]
    Version,
    #[error("not the expected kind of object")]
    Kind,
    /// Band 0 mail is public and is not carried this way.
    #[error("not a sealed Band 2 object")]
    NotSealed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Mail,
    Receipt,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Receipt => "receipt",
        }
    }
}

/// A Grid name: letters, digits, `.` and `-`.
pub fn is_grid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_GRID_NAME
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn grid_name(at: &'static str, s: &str) -> Result<String, FormatError> {
    is_grid_name(s)
        .then(|| s.to_owned())
        .ok_or(FormatError::BadValue(at))
}

/// Names one message on every route: the Station it began at and 16 bytes
/// that Station chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgId {
    pub station: String,
    pub random: [u8; 16],
}

impl MsgId {
    fn write(&self, out: &mut Vec<u8>) {
        cbor::array(out, 2);
        cbor::text(out, &self.station);
        cbor::bytes(out, &self.random);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        r.array_of("msg_id", 2)?;
        Ok(Self {
            station: grid_name("msg_id", r.text("msg_id")?)?,
            random: r.fixed("msg_id")?,
        })
    }
}

/// As the gateway API and the Stations' records write it.
impl std::fmt::Display for MsgId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let random = crate::stations::ca::hex(&self.random);
        write!(f, "{random}@{}", self.station.to_ascii_lowercase())
    }
}

/// An envelope address, with the sender's word on where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A mailbox on a Station.
    Grid(String),
    Internet(String),
}

impl Address {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Grid(s) | Self::Internet(s) => s,
        }
    }

    fn read(r: &mut Reader<'_>, at: &'static str) -> Result<Self, FormatError> {
        r.array_of(at, 2)?;
        let tag = r.uint(at)?;
        let address = r.text(at)?;
        let bad = FormatError::BadValue(at);
        let Some((local, domain)) = address.split_once('@') else {
            return Err(bad);
        };
        let local_ok = !local.is_empty()
            && !local.starts_with('-')
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._%+=!#&*/?^`{|}~-".contains(&b));
        let domain_ok = match tag {
            0 => is_grid_name(domain),
            _ => {
                !domain.is_empty()
                    && domain
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            }
        };
        if address.len() > 320 || !local_ok || !domain_ok {
            return Err(bad);
        }
        match tag {
            0 => Ok(Self::Grid(address.to_owned())),
            1 => Ok(Self::Internet(address.to_owned())),
            _ => Err(bad),
        }
    }
}

/// What a `mail` object carries. The format's other fields (creation time,
/// list of parts, copy of the Message-ID) are checked when it is read and
/// left out here: the Wharf has no use for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    pub msg_id: MsgId,
    pub from: Address,
    pub to: Address,
    pub cc: Vec<Address>,
    /// The message, still compressed.
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BodyError {
    #[error("the message is over the size limit")]
    TooLarge,
    #[error("the message does not decompress")]
    Bad,
    /// Says nothing about the message.
    #[error("no memory to decompress the message")]
    NoMemory,
}

impl Mail {
    pub(crate) fn read(plain: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(plain);
        let (mut msg_id, mut from, mut to, mut cc) = (None, None, None, None);
        let (mut created, mut parts, mut body, mut compression) = (None, None, None, None);
        r.map("mail", |key, r| {
            match key {
                "msg_id" => msg_id = Some(MsgId::read(r)?),
                "created" => created = Some(r.uint("created")?),
                "from" => from = Some(Address::read(r, "from")?),
                "to" => to = Some(Address::read(r, "to")?),
                "cc" => {
                    let n = r.array("cc", 3)?;
                    let all: Result<Vec<_>, _> = (0..n).map(|_| Address::read(r, "cc")).collect();
                    cc = Some(all?);
                }
                "components" => parts = Some(components(r)?),
                "body" => body = Some(r.bytes("body")?.to_vec()),
                "compression" => {
                    if r.text("compression")? != "xz" {
                        return Err(FormatError::BadValue("compression"));
                    }
                    compression = Some(());
                }
                "rfc_message_id" => {
                    let id = r.text("rfc_message_id")?;
                    if id.is_empty() || id.len() > 998 || !id.bytes().all(|b| b.is_ascii_graphic())
                    {
                        return Err(FormatError::BadValue("rfc_message_id"));
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        r.end()?;
        created.ok_or(FormatError::Missing("created"))?;
        parts.ok_or(FormatError::Missing("components"))?;
        compression.ok_or(FormatError::Missing("compression"))?;
        Ok(Self {
            msg_id: msg_id.ok_or(FormatError::Missing("msg_id"))?,
            from: from.ok_or(FormatError::Missing("from"))?,
            to: to.ok_or(FormatError::Missing("to"))?,
            cc: cc.ok_or(FormatError::Missing("cc"))?,
            body: body.ok_or(FormatError::Missing("body"))?,
        })
    }

    /// The RFC 5322 message, of at most `cap` bytes.
    pub fn message(&self, cap: usize) -> Result<Vec<u8>, BodyError> {
        use liblzma::stream::{Action, Error, Status, Stream};
        let failed = |e| match e {
            Error::Mem => BodyError::NoMemory,
            _ => BodyError::Bad,
        };
        let mut xz = Stream::new_stream_decoder(XZ_MEMLIMIT, 0).map_err(failed)?;
        let mut out = Vec::new();
        loop {
            if out.len() > cap {
                return Err(BodyError::TooLarge);
            }
            if out.len() == out.capacity() {
                // In steps, and never past one byte over the cap.
                let step = out.capacity().max(64 * 1024);
                out.reserve_exact(step.min(cap + 1 - out.len()));
            }
            let used = usize::try_from(xz.total_in()).map_err(|_| BodyError::Bad)?;
            match xz
                .process_vec(&self.body[used..], &mut out, Action::Finish)
                .map_err(failed)?
            {
                Status::StreamEnd => break,
                // There was room for output, so the input ended too early.
                Status::MemNeeded => return Err(BodyError::Bad),
                Status::Ok | Status::GetCheck => {}
            }
        }
        if out.len() > cap {
            return Err(BodyError::TooLarge);
        }
        if xz.total_in() != self.body.len() as u64 {
            return Err(BodyError::Bad);
        }
        Ok(out)
    }
}

/// The list of parts: only its form is checked.
fn components(r: &mut Reader<'_>) -> Result<(), FormatError> {
    const AT: &str = "components";
    let mut ids = std::collections::HashSet::new();
    for _ in 0..r.array(AT, 1)? {
        let (mut id, mut media_type, mut size) = (None, None, None);
        r.map(AT, |key, r| {
            match key {
                "id" => id = Some(r.uint(AT)?),
                "media_type" => media_type = Some(r.text(AT)?),
                "size" => size = Some(r.uint(AT)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        let (Some(id), Some(t), Some(_)) = (id, media_type, size) else {
            return Err(FormatError::Missing(AT));
        };
        let type_ok = t.len() <= 255 && t.contains('/') && t.bytes().all(|b| b.is_ascii_graphic());
        if !type_ok || !ids.insert(id) {
            return Err(FormatError::BadValue(AT));
        }
    }
    Ok(())
}

/// A `wharf_stored` receipt: the Wharf durably holds the `mail` object
/// `item_id`. It says nothing of delivery (ADR-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt<'a> {
    pub msg_id: &'a MsgId,
    pub item_id: [u8; 16],
    /// The Wharf's own Grid name.
    pub issuer: &'a str,
    /// Unix seconds.
    pub at: u64,
}

impl Receipt<'_> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        item(|out| {
            cbor::map(
                out,
                vec![
                    ("msg_id", item(|o| self.msg_id.write(o))),
                    ("mail_fp", item(|o| cbor::bytes(o, &self.item_id))),
                    ("status", item(|o| cbor::text(o, "wharf_stored"))),
                    ("issuer", item(|o| cbor::text(o, self.issuer))),
                    ("at", item(|o| cbor::uint(o, self.at))),
                ],
            );
        })
    }
}

/// The three clear items of a sealed object, without the head of the array
/// around them: version, kind and outer map.
fn encode_header(kind: Kind, dest: &str) -> Vec<u8> {
    item(|out| {
        cbor::array(out, 2);
        cbor::uint(out, 0);
        cbor::uint(out, 1);
        cbor::text(out, kind.name());
        cbor::map(
            out,
            vec![
                ("band", item(|o| cbor::uint(o, 2))),
                ("class", item(|o| cbor::text(o, "ordinary"))),
                ("dest", item(|o| cbor::text(o, dest))),
            ],
        );
    })
}

/// Reads what [`encode_header`] writes, and the head of the array. Returns
/// where the object goes.
fn read_header(r: &mut Reader<'_>, kind: Kind) -> Result<String, FormatError> {
    r.array_of("object", 4)?;
    r.array_of("version", 2)?;
    if (r.uint("version")?, r.uint("version")?) != (0, 1) {
        return Err(FormatError::Version);
    }
    if r.text("kind")? != kind.name() {
        return Err(FormatError::Kind);
    }
    let (mut band, mut class, mut dest) = (None, None, None);
    r.map("outer", |key, r| {
        match key {
            "band" => band = Some(r.uint("band")?),
            "class" => class = Some(r.text("class")?),
            "dest" => dest = Some(grid_name("dest", r.text("dest")?)?),
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    match (band, class) {
        (Some(2), Some("ordinary")) => {}
        (Some(0), Some("emergency")) => return Err(FormatError::NotSealed),
        (Some(_), Some(_)) => return Err(FormatError::BadValue("outer")),
        _ => return Err(FormatError::Missing("outer")),
    }
    dest.ok_or(FormatError::Missing("dest"))
}
