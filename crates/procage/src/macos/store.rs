//! Compiled profiles on disk, below a directory the caller names
//! ([`CageOptions::with_profile_cache`](crate::CageOptions::with_profile_cache)).
//!
//! What is in the store is applied to children, so who can write it decides
//! what those children may do. The store is a directory of a fixed name,
//! `procage-profiles`, which every policy that keeps the trust-handoff class
//! denies its children to create, change or move. It must belong to the
//! caller and be open to nobody else (modes 0700 and 0600), and so must each
//! file: a directory that came with a checkout or an archive is not. The digest
//! in a file finds damage; it proves nothing about who wrote the file.
//!
//! A file is named by its key, which covers all a compile depends on. Files
//! are written beside their place and renamed into it. Any fault but a
//! directory that others could write costs a compile, never the cage.

use std::ffi::{CStr, CString, OsStr};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use super::{profiles, sys};

/// The store's name below the directory the caller names, denied to caged
/// processes by [`procage_policy::presets::HANDOFF_ANYWHERE`].
const NAME: &CStr = c"procage-profiles";
/// How many files the store keeps.
pub(crate) const FILES: usize = 64;
/// The largest file read: many times the largest profile seen.
const MAX: u64 = 1 << 20;
/// What a file starts with; the digit is the format's version.
const MAGIC: &[u8; 16] = b"procage profile1";
const HEADER: usize = 16 + 32 + 32;

/// An open store.
#[derive(Debug)]
pub(crate) struct Store {
    dir: OwnedFd,
}

/// The key of `profile` compiled with `params` by this host's compiler, or
/// `None` when the host does not say which it has.
pub(crate) fn key(profile: &str, params: &[(String, String)]) -> Option<[u8; 32]> {
    let compiler = sys::compiler_id()?;
    let version = env!("CARGO_PKG_VERSION");
    Some(key_of(version, &compiler, profile, params))
}

fn key_of(version: &str, compiler: &str, profile: &str, params: &[(String, String)]) -> [u8; 32] {
    let mut h = Sha256::new();
    for field in [version, std::env::consts::ARCH, compiler] {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    h.update(profiles::digest(profile, params));
    h.finalize().into()
}

fn hex(key: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    key.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn file_name(key: &[u8; 32]) -> CString {
    CString::new(hex(key)).unwrap_or_else(|_| unreachable!("hex digits only"))
}

/// Why a file or directory with these properties is not the caller's alone.
fn shared(fd: &OwnedFd, meta: &std::fs::Metadata) -> Option<&'static str> {
    if meta.uid() != sys::euid() {
        Some("belongs to another user")
    } else if meta.mode() & 0o077 != 0 {
        Some("is open to its group or to everyone")
    } else if sys::has_acl(fd) {
        Some("has an access control list, which may let others write")
    } else {
        None
    }
}

impl Store {
    /// The store below `dir`, both made (mode 0700) when missing. `Err` says
    /// why the store cannot be trusted; `Ok(None)`: there is none to use
    /// (it cannot be made or opened).
    pub(crate) fn open(dir: &Path) -> Result<Option<Store>, &'static str> {
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
        let Ok(path) = CString::new(
            dir.join(OsStr::from_bytes(NAME.to_bytes()))
                .as_os_str()
                .as_bytes(),
        ) else {
            return Err("has a NUL byte in its name");
        };
        let _ = std::fs::DirBuilder::new()
            .mode(0o700)
            .create(OsStr::from_bytes(path.to_bytes()));
        let fd = match sys::open_dir(&path) {
            Ok((fd, _)) => fd,
            Err(e) => {
                return match e.raw_os_error() {
                    // The kernel says ENOTDIR of a link too.
                    Some(libc::ELOOP | libc::ENOTDIR) => {
                        Err("is a symbolic link or not a directory")
                    }
                    _ => Ok(None),
                };
            }
        };
        let file = std::fs::File::from(fd);
        let Ok(meta) = file.metadata() else {
            return Ok(None);
        };
        let dir = OwnedFd::from(file);
        match shared(&dir, &meta) {
            Some(reason) => Err(reason),
            None => Ok(Some(Store { dir })),
        }
    }

    /// The profile stored under `key`, if a file the caller alone can write
    /// holds it undamaged.
    pub(crate) fn load(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        let mut file = std::fs::File::from(sys::open_at(&self.dir, &file_name(key)).ok()?);
        let meta = file.metadata().ok()?;
        // A file with a second name could be written through it. (It has none
        // when another process just stored the key again.)
        if !meta.is_file() || meta.nlink() > 1 || meta.len() > MAX {
            return None;
        }
        let mut content = Vec::with_capacity(usize::try_from(meta.len()).ok()? + 1);
        (&mut file).take(MAX + 1).read_to_end(&mut content).ok()?;
        if shared(&OwnedFd::from(file), &meta).is_some() {
            return None;
        }
        let (header, bytes) = content.split_at_checked(HEADER)?;
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let sound =
            header[..16] == MAGIC[..] && header[16..48] == key[..] && header[48..] == digest;
        sound.then(|| content.split_off(HEADER))
    }

    /// Stores `bytes` under `key`, and removes the oldest files beyond
    /// [`FILES`]. A failure leaves the store as it was.
    pub(crate) fn save(&self, key: &[u8; 32], bytes: &[u8]) {
        if (bytes.len() + HEADER) as u64 > MAX {
            return;
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = CString::new(format!("new-{}-{n}", std::process::id()))
            .unwrap_or_else(|_| unreachable!("digits only"));
        if self.write(&temp, key, bytes).is_err()
            || sys::rename_at(&self.dir, &temp, &file_name(key)).is_err()
        {
            let _ = sys::unlink_at(&self.dir, &temp);
        }
        self.prune();
    }

    fn write(&self, name: &CStr, key: &[u8; 32], bytes: &[u8]) -> io::Result<()> {
        let mut content = Vec::with_capacity(HEADER + bytes.len());
        content.extend_from_slice(MAGIC);
        content.extend_from_slice(key);
        content.extend_from_slice(&Sha256::digest(bytes));
        content.extend_from_slice(bytes);
        std::fs::File::from(sys::create_at(&self.dir, name)?).write_all(&content)
    }

    /// Removes the oldest files beyond [`FILES`], whatever they are named:
    /// a writer that was killed leaves a temporary one.
    fn prune(&self) {
        let Ok(names) = sys::names_in(&self.dir) else {
            return;
        };
        if names.len() <= FILES {
            return;
        }
        let mut aged: Vec<_> = names
            .into_iter()
            .map(|name| (sys::modified_at(&self.dir, &name), name))
            .collect();
        aged.sort();
        for (_, name) in &aged[..aged.len() - FILES] {
            let _ = sys::unlink_at(&self.dir, name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fresh directory, removed at the end.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Tmp {
            let dir =
                std::env::temp_dir().join(format!("procage-store-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Tmp(dir)
        }
        fn store(&self) -> PathBuf {
            self.0.join("procage-profiles")
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn k(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn the_name_is_denied_to_caged_processes() {
        let name = NAME.to_str().unwrap();
        assert!(procage_policy::presets::HANDOFF_ANYWHERE.contains(&name));
    }

    #[test]
    fn a_stored_profile_comes_back() {
        let tmp = Tmp::new("roundtrip");
        // Missing parents are made.
        let dir = tmp.0.join("a/b");
        let store = Store::open(&dir).unwrap().unwrap();
        assert_eq!(store.load(&k(1)), None);
        store.save(&k(1), b"bytes");
        assert_eq!(store.load(&k(1)).as_deref(), Some(&b"bytes"[..]));
        assert_eq!(store.load(&k(2)), None);
        let again = Store::open(&dir).unwrap().unwrap();
        assert_eq!(again.load(&k(1)).as_deref(), Some(&b"bytes"[..]));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&dir.join("procage-profiles")), 0o700);
        let file = dir.join("procage-profiles").join(hex(&k(1)));
        assert_eq!(mode(&file), 0o600);
    }

    #[test]
    fn a_damaged_file_is_not_used() {
        let tmp = Tmp::new("damage");
        let store = Store::open(&tmp.0).unwrap().unwrap();
        store.save(&k(1), b"some bytecode");
        let file = tmp.store().join(hex(&k(1)));
        let good = std::fs::read(&file).unwrap();
        for n in 0..good.len() {
            std::fs::write(&file, &good[..n]).unwrap();
            assert_eq!(store.load(&k(1)), None, "truncated to {n}");
            let mut bad = good.clone();
            bad[n] ^= 1;
            std::fs::write(&file, &bad).unwrap();
            assert_eq!(store.load(&k(1)), None, "byte {n} changed");
        }
        let mut longer = good.clone();
        longer.push(0);
        std::fs::write(&file, &longer).unwrap();
        assert_eq!(store.load(&k(1)), None, "longer");
        std::fs::write(&file, &good).unwrap();
        assert!(store.load(&k(1)).is_some());
        // Under another key's name.
        std::fs::copy(&file, tmp.store().join(hex(&k(2)))).unwrap();
        assert_eq!(store.load(&k(2)), None);
        // A damaged one is replaced.
        std::fs::write(&file, b"").unwrap();
        store.save(&k(1), b"some bytecode");
        assert!(store.load(&k(1)).is_some());
    }

    #[test]
    fn a_file_open_to_others_is_not_used() {
        let tmp = Tmp::new("files");
        let store = Store::open(&tmp.0).unwrap().unwrap();
        store.save(&k(1), b"x");
        let file = tmp.store().join(hex(&k(1)));
        let mode = |m| std::fs::set_permissions(&file, PermissionsExt::from_mode(m)).unwrap();
        for m in [0o620, 0o602, 0o644] {
            mode(m);
            assert_eq!(store.load(&k(1)), None, "{m:o}");
        }
        mode(0o600);
        assert!(store.load(&k(1)).is_some());
        let second = tmp.0.join("second");
        std::fs::hard_link(&file, &second).unwrap();
        assert_eq!(store.load(&k(1)), None, "a second name");
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&second, &file).unwrap();
        assert_eq!(store.load(&k(1)), None, "a link");
        std::fs::remove_file(&file).unwrap();
        // Opening a FIFO must not block.
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(store.load(&k(1)), None, "a FIFO");
    }

    #[test]
    fn a_directory_open_to_others_is_refused() {
        let tmp = Tmp::new("dirs");
        drop(Store::open(&tmp.0).unwrap().unwrap());
        let dir = tmp.store();
        let reason = || Store::open(&tmp.0).unwrap_err();
        for m in [0o770, 0o707, 0o1777, 0o755] {
            std::fs::set_permissions(&dir, PermissionsExt::from_mode(m)).unwrap();
            assert!(reason().contains("is open to"), "{m:o}");
        }
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        let acl = |args: &[&str]| {
            let status = std::process::Command::new("/bin/chmod")
                .args(args)
                .arg(&dir)
                .status()
                .unwrap();
            assert!(status.success());
        };
        acl(&["+a", "everyone allow add_file"]);
        assert!(reason().contains("access control list"));
        acl(&["-N"]);
        assert!(Store::open(&tmp.0).unwrap().is_some());
        std::fs::remove_dir(&dir).unwrap();
        std::fs::write(&dir, b"").unwrap();
        assert_eq!(reason(), "is a symbolic link or not a directory");
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir(tmp.0.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("elsewhere", &dir).unwrap();
        assert_eq!(reason(), "is a symbolic link or not a directory");
        // Root's directory, seen as this user.
        assert_ne!(sys::euid(), 0, "tests do not run as root");
        let (fd, _) = sys::open_dir(c"/usr").unwrap();
        let meta = std::fs::metadata("/usr").unwrap();
        assert_eq!(shared(&fd, &meta), Some("belongs to another user"));
    }

    #[test]
    fn a_store_that_cannot_be_written_is_no_error() {
        let tmp = Tmp::new("readonly");
        std::fs::set_permissions(&tmp.0, PermissionsExt::from_mode(0o500)).unwrap();
        assert!(Store::open(&tmp.0).unwrap().is_none());
        assert!(Store::open(&tmp.0.join("deeper")).unwrap().is_none());
        std::fs::set_permissions(&tmp.0, PermissionsExt::from_mode(0o700)).unwrap();
        let store = Store::open(&tmp.0).unwrap().unwrap();
        std::fs::set_permissions(tmp.store(), PermissionsExt::from_mode(0o500)).unwrap();
        store.save(&k(1), b"x");
        assert_eq!(store.load(&k(1)), None);
        std::fs::set_permissions(tmp.store(), PermissionsExt::from_mode(0o700)).unwrap();
    }

    #[test]
    fn the_store_is_bounded_and_drops_the_oldest() {
        let tmp = Tmp::new("bound");
        let store = Store::open(&tmp.0).unwrap().unwrap();
        // Left by a writer that was killed.
        std::fs::write(tmp.store().join("new-1-0"), b"").unwrap();
        for n in 0..100 {
            store.save(&k(n), &[n]);
            // The file system's times are in nanoseconds; a tick apart.
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        let names: Vec<_> = std::fs::read_dir(tmp.store())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), FILES, "{names:?}");
        assert!(!names.contains(&"new-1-0".into()));
        assert!(store.load(&k(99)).is_some());
        assert!(store.load(&k(0)).is_none());
    }

    #[test]
    fn concurrent_writers_leave_a_whole_file() {
        let tmp = Tmp::new("writers");
        let bytes: Vec<u8> = (0..100_000u32).map(|n| n.to_le_bytes()[0]).collect();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let store = Store::open(&tmp.0).unwrap().unwrap();
                    for _ in 0..20 {
                        store.save(&k(1), &bytes);
                        assert!(store.load(&k(1)).as_ref() == Some(&bytes));
                    }
                });
            }
        });
        assert_eq!(std::fs::read_dir(tmp.store()).unwrap().count(), 1);
    }

    /// Everything a compile depends on is in the key, and no two inputs
    /// share an encoding.
    #[test]
    fn the_key_covers_what_a_compile_depends_on() {
        let base = key_of("1", "A", "p", &[]);
        let param = [("n".to_string(), "v".to_string())];
        for other in [
            key_of("2", "A", "p", &[]),
            key_of("1", "B", "p", &[]),
            key_of("1", "A", "q", &[]),
            key_of("1", "A", "p", &param),
        ] {
            assert_ne!(base, other);
        }
        assert_ne!(key_of("12", "3", "p", &[]), key_of("1", "23", "p", &[]));
        assert!(sys::compiler_id().is_some(), "this host names its compiler");
    }
}
