//! The records `getattrlistbulk(2)` writes for the macOS link check, read
//! with every bound checked: the buffer comes from the kernel, but its
//! names come from directories earlier runs could write.
//!
//! The request is fixed (see [`COMMON`] and [`FILE`], with
//! `FSOPT_PACK_INVAL_ATTRS`, so every requested common attribute is
//! packed, with a default when invalid). A record, as measured on APFS
//! (macOS 27.2):
//!
//! ```text
//! u32 length | u32 returned[5] | [u32 error, when returned says so]
//! | i32 name offset, u32 name length | i32 device | u32 object type
//! | u32 owner | u64 file id | [u32 link count, when returned says so]
//! | name bytes (NUL-terminated) ...
//! ```
//!
//! The error comes first (not in bit order), and the link count, a file
//! attribute, only for objects that are not directories. All values are in
//! the host's byte order; the name offset is relative to its own field. A
//! record with an error, or without an attribute the link check needs,
//! is an unreadable entry.

/// `ATTR_CMN_RETURNED_ATTRS | NAME | DEVID | OBJTYPE | OWNERID | FILEID |
/// ERROR`.
pub const COMMON: u32 = RETURNED | NAME | DEVID | OBJTYPE | OWNERID | FILEID | ERROR;
/// `ATTR_FILE_LINKCOUNT`.
pub const FILE: u32 = LINKCOUNT;

const RETURNED: u32 = 0x8000_0000;
const NAME: u32 = 0x0000_0001;
const DEVID: u32 = 0x0000_0002;
const OBJTYPE: u32 = 0x0000_0008;
const OWNERID: u32 = 0x0000_8000;
const FILEID: u32 = 0x0200_0000;
const ERROR: u32 = 0x2000_0000;
const LINKCOUNT: u32 = 0x0000_0001;

/// The size of the smallest record: no error, no link count, no name.
const FIXED: usize = 4 + 20 + 8 + 4 + 4 + 4 + 8;

/// `vtype` values (`sys/vnode.h`).
const VREG: u32 = 1;
const VDIR: u32 = 2;
const VLNK: u32 = 5;

/// What a record says about one directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// The entry's name, without the NUL.
    pub name: &'a [u8],
    /// `None` when the attributes the link check needs were not all
    /// returned, or the kernel reported an error for the entry.
    pub meta: Option<Attrs>,
}

/// The attributes the link check needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attrs {
    /// File, directory, symbolic link or other.
    pub kind: Kind,
    /// The number of names (0 for anything but a regular file).
    pub links: u32,
    /// The device (`dev_t`).
    pub dev: i32,
    /// The file id (inode).
    pub ino: u64,
    /// The owner's uid.
    pub uid: u32,
}

/// The kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
    /// Anything else.
    Other,
}

/// A buffer that is not `count` well-formed records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Reads `count` records from the start of `buf`. Any record that does
/// not fit the buffer, is shorter than the fixed part, or whose name lies
/// outside it or is not NUL-terminated makes the whole buffer
/// [`Malformed`]; nothing is read past `buf`.
pub fn parse(buf: &[u8], count: usize) -> Result<Vec<Record<'_>>, Malformed> {
    let mut out = Vec::with_capacity(count.min(buf.len() / FIXED));
    let mut at = 0usize;
    for _ in 0..count {
        let rest = buf.get(at..).ok_or(Malformed)?;
        let len = u32_at(rest, 0).ok_or(Malformed)? as usize;
        if len < FIXED || len > rest.len() {
            return Err(Malformed);
        }
        let record = &rest[..len];
        out.push(read(record).ok_or(Malformed)?);
        at += len;
    }
    Ok(out)
}

/// One record of at least [`FIXED`] bytes.
fn read(r: &[u8]) -> Option<Record<'_>> {
    let common = u32_at(r, 4)?;
    let file = u32_at(r, 16)?;
    let mut at = 24;
    if common & ERROR != 0 {
        let error = u32_at(r, at)?;
        at += 4;
        if error != 0 {
            return Some(Record {
                name: &[],
                meta: None,
            });
        }
    }
    let name_at = at;
    let offset = i32::from_ne_bytes(r.get(at..at + 4)?.try_into().ok()?);
    let name_len = u32_at(r, at + 4)? as usize;
    let dev = i32::from_ne_bytes(r.get(at + 8..at + 12)?.try_into().ok()?);
    let objtype = u32_at(r, at + 12)?;
    let uid = u32_at(r, at + 16)?;
    let ino = u64_at(r, at + 20)?;
    at += 28;
    let links = if file & LINKCOUNT != 0 {
        at += 4;
        Some(u32_at(r, at - 4)?)
    } else {
        None
    };
    let start = usize::try_from(i64::try_from(name_at).ok()? + i64::from(offset)).ok()?;
    let end = start.checked_add(name_len)?;
    // The name ends with its NUL, inside the record, past the attributes.
    if start < at || name_len == 0 || end > r.len() || r[end - 1] != 0 {
        return None;
    }
    let name = &r[start..end - 1];
    if name.contains(&0) {
        return None;
    }
    let kind = match objtype {
        VREG => Kind::File,
        VDIR => Kind::Dir,
        VLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    let needed = NAME | DEVID | OBJTYPE | OWNERID | FILEID;
    let complete = common & needed == needed && (kind != Kind::File || links.is_some());
    let meta = complete.then_some(Attrs {
        kind,
        links: if kind == Kind::File {
            links.unwrap_or(0)
        } else {
            0
        },
        dev,
        ino,
        uid,
    });
    Some(Record { name, meta })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record as the kernel writes it: `error` packed when `Some`, the
    /// link count when `links` is `Some`.
    fn record(name: &[u8], objtype: u32, links: Option<u32>, error: Option<u32>) -> Vec<u8> {
        let mut r = Vec::new();
        let common = COMMON & if error.is_some() { !0 } else { !ERROR };
        let file = if links.is_some() { FILE } else { 0 };
        r.extend(0u32.to_ne_bytes());
        r.extend(common.to_ne_bytes());
        r.extend([0u32, 0, file, 0].iter().flat_map(|v| v.to_ne_bytes()));
        if let Some(e) = error {
            r.extend(e.to_ne_bytes());
        }
        let name_at = r.len();
        let fixed = name_at + 28 + if links.is_some() { 4 } else { 0 };
        r.extend(((fixed - name_at) as i32).to_ne_bytes());
        r.extend(((name.len() + 1) as u32).to_ne_bytes());
        r.extend(7i32.to_ne_bytes()); // dev
        r.extend(objtype.to_ne_bytes());
        r.extend(501u32.to_ne_bytes());
        r.extend(42u64.to_ne_bytes());
        if let Some(l) = links {
            r.extend(l.to_ne_bytes());
        }
        r.extend(name);
        r.push(0);
        r.resize(r.len().div_ceil(8) * 8, 0);
        let len = r.len() as u32;
        r[..4].copy_from_slice(&len.to_ne_bytes());
        r
    }

    #[test]
    fn records_are_read() {
        let mut buf = record(b"a", VREG, Some(2), Some(0));
        buf.extend(record(b"dir", VDIR, None, Some(0)));
        buf.extend(record(b"link", VLNK, Some(1), None));
        let got = parse(&buf, 3).unwrap();
        assert_eq!(got[0].name, b"a");
        let a = got[0].meta.unwrap();
        assert_eq!(
            (a.kind, a.links, a.dev, a.ino, a.uid),
            (Kind::File, 2, 7, 42, 501)
        );
        assert_eq!(got[1].meta.unwrap().kind, Kind::Dir);
        assert_eq!(got[2].meta.unwrap().kind, Kind::Symlink);
    }

    #[test]
    fn an_entry_without_its_attributes_is_unreadable() {
        let buf = record(b"a", VREG, None, Some(0));
        assert_eq!(parse(&buf, 1).unwrap()[0].meta, None);
        let buf = record(b"a", VREG, Some(2), Some(13));
        assert_eq!(parse(&buf, 1).unwrap()[0].meta, None);
        // A directory needs no link count.
        let buf = record(b"d", VDIR, None, Some(0));
        assert!(parse(&buf, 1).unwrap()[0].meta.is_some());
    }

    #[test]
    fn malformed_buffers_are_refused() {
        let good = record(b"name", VREG, Some(1), Some(0));
        let name_at = 28;
        assert!(parse(&good, 1).is_ok());
        // Truncated anywhere (the last bytes are padding).
        for cut in 0..good.len() - 3 {
            assert_eq!(parse(&good[..cut], 1), Err(Malformed), "cut at {cut}");
        }
        // More records than the buffer holds.
        assert_eq!(parse(&good, 2), Err(Malformed));
        // A length below the fixed part, or past the buffer.
        let mut short = good.clone();
        short[..4].copy_from_slice(&40u32.to_ne_bytes());
        assert_eq!(parse(&short, 1), Err(Malformed));
        let mut long = good.clone();
        long[..4].copy_from_slice(&1000u32.to_ne_bytes());
        assert_eq!(parse(&long, 1), Err(Malformed));
        // A name outside the record, into the fixed part, or without NUL.
        for offset in [-28i32, 0, 4, 1000, i32::MIN, i32::MAX] {
            let mut bad = good.clone();
            bad[name_at..name_at + 4].copy_from_slice(&offset.to_ne_bytes());
            assert_eq!(parse(&bad, 1), Err(Malformed), "offset {offset}");
        }
        let mut no_nul = good.clone();
        let at = name_at + 32 + 4;
        no_nul[at] = b'x';
        assert_eq!(parse(&no_nul, 1), Err(Malformed));
        let mut huge = good;
        huge[name_at + 4..name_at + 8].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(parse(&huge, 1), Err(Malformed));
    }
}
