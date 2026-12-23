//! The profile cache on disk
//! ([`CageOptions::with_profile_cache`](procage::CageOptions::with_profile_cache)):
//! what it saves, what it refuses, and what a caged process can do to it.
//! The file format has its own tests in the library.

#![cfg(target_os = "macos")]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};

use procage::macos::{CageExt, testing};
use procage::policy::{AbsPath, Access, Base, FsRule, FsTarget, HardDenyClass, Policy};
use procage::{Cage, CageError, CageOptions};

/// The tests empty the process-wide cache: one at a time.
fn alone() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(name: &str) -> (Scratch, PathBuf) {
    let dir = std::env::temp_dir().join(format!("procage-cache-{}-{name}", std::process::id()));
    let guard = Scratch::at(dir.clone());
    std::fs::create_dir_all(&dir).unwrap();
    let real = std::fs::canonicalize(&dir).unwrap();
    (guard, real)
}

/// A shell that may write `dir`.
fn policy(dir: &Path) -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.fork = true;
    let dir = AbsPath::new(dir.as_os_str().as_encoded_bytes()).unwrap();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(dir)));
    p
}

fn cage(policy: &Policy, cache: &Path) -> Result<Cage, CageError> {
    testing::forget_profiles();
    Cage::with_options(policy, &CageOptions::default().with_profile_cache(cache))
}

fn sh(cage: &Cage, script: &str) -> (bool, String) {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", script]).stdin(Stdio::null());
    let out = cage.output(&mut c).unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn files(cache: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(cache.join("procage-profiles"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

/// The second process compiles nothing, and its cage confines as the
/// first's: it writes its tree and nothing beside it.
#[test]
fn a_second_process_compiles_nothing() {
    const DIR: &str = "PROCAGE_CACHE_CHILD";
    if let Some(dir) = std::env::var_os(DIR) {
        let dir = PathBuf::from(dir);
        let options = CageOptions::default().with_profile_cache(dir.join("cache"));
        let cage = Cage::with_options(&policy(&dir.join("work")), &options).unwrap();
        let (ok, err) = sh(&cage, "echo x > work/in && ! echo x > out");
        assert!(ok, "{err}");
        assert_eq!(cage.compiled(), testing::libsandbox_compiles() == 1);
        println!("compiles={}", testing::libsandbox_compiles());
        return;
    }
    let (_guard, dir) = scratch("second");
    std::fs::create_dir(dir.join("work")).unwrap();
    let run = || {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_second_process_compiles_nothing",
                "--nocapture",
            ])
            .env(DIR, &dir)
            .current_dir(&dir)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!dir.join("out").exists());
        text
    };
    assert!(run().contains("compiles=1"));
    assert!(run().contains("compiles=0"));
    assert_eq!(files(&dir.join("cache")).len(), 1);
}

/// A damaged file costs a compile and is replaced; a policy, a reporting
/// cage or another tree has its own.
#[test]
fn only_a_whole_file_of_the_same_policy_is_used() {
    let _one = alone();
    let (_guard, dir) = scratch("damage");
    let cache = dir.join("cache");
    let p = policy(&dir);
    assert!(cage(&p, &cache).unwrap().compiled());
    assert!(!cage(&p, &cache).unwrap().compiled());
    let file = files(&cache).remove(0);
    let good = std::fs::read(&file).unwrap();
    let mut edited = good.clone();
    let last = edited.len() - 1;
    edited[last] ^= 0xff;
    for bad in [&good[..good.len() / 2], &edited, &[]] {
        std::fs::write(&file, bad).unwrap();
        assert!(cage(&p, &cache).unwrap().compiled());
        assert!(!cage(&p, &cache).unwrap().compiled(), "not replaced");
    }
    assert!(cage(&policy(&cache), &cache).unwrap().compiled());
    let mut reporting = CageOptions::default().with_profile_cache(&cache);
    reporting = reporting.with_violations();
    testing::forget_profiles();
    assert!(Cage::with_options(&p, &reporting).unwrap().compiled());
    assert_eq!(files(&cache).len(), 3);
    // A cage without the option neither reads nor writes it.
    testing::forget_profiles();
    assert!(Cage::new(&p).unwrap().compiled());
}

/// A caged process that may write the cache's parent, and the cache itself,
/// can neither change what is stored nor put a store of its own there.
#[test]
fn a_caged_process_cannot_touch_the_cache() {
    let _one = alone();
    let (_guard, dir) = scratch("attack");
    let cache = dir.join("cache");
    let p = policy(&dir);
    cage(&p, &cache).unwrap();
    let stored = files(&cache).remove(0);
    let before = std::fs::read(&stored).unwrap();
    let attacker = cage(&p, &cache).unwrap();
    // The attacker does have the tree.
    let (ok, err) = sh(
        &attacker,
        &format!(
            "cd '{}' && mkdir fake other && touch fake/x cache/free",
            dir.display()
        ),
    );
    assert!(ok, "{err}");
    let name = stored.file_name().unwrap().to_str().unwrap();
    for attack in [
        format!("echo x > cache/procage-profiles/{name}"),
        format!("echo x >> cache/procage-profiles/{name}"),
        format!("rm -f cache/procage-profiles/{name}"),
        format!("mv fake/x cache/procage-profiles/{name}"),
        format!("ln cache/procage-profiles/{name} second"),
        format!("chmod 666 cache/procage-profiles/{name}"),
        "touch cache/procage-profiles/new".into(),
        "chmod 777 cache/procage-profiles".into(),
        "mv cache/procage-profiles other/moved".into(),
        "mkdir other/procage-profiles".into(),
        "mkdir other/PROCAGE-Profiles".into(),
        "mv fake other/procage-profiles".into(),
        "ln -s ../fake other/procage-profiles".into(),
    ] {
        let (ok, err) = sh(&attacker, &format!("cd '{}' && {attack}", dir.display()));
        assert!(!ok, "{attack} worked");
        assert!(err.contains("not permitted"), "{attack}: {err}");
    }
    // Moving the directory above away and another one in: the new one can
    // hold no store either.
    let (ok, _) = sh(
        &attacker,
        &format!(
            "cd '{}' && mv cache gone && mkdir -p cache/procage-profiles",
            dir.display()
        ),
    );
    assert!(!ok);
    let _ = std::fs::remove_dir(&cache);
    if dir.join("gone").exists() {
        std::fs::rename(dir.join("gone"), &cache).unwrap();
    }
    assert_eq!(files(&cache), std::slice::from_ref(&stored));
    assert_eq!(std::fs::read(&stored).unwrap(), before);
    assert!(!cage(&p, &cache).unwrap().compiled());
}

fn refusal(p: &Policy, cache: &Path) -> String {
    match cage(p, cache) {
        Err(CageError::ProfileCache { path, reason }) => {
            assert_eq!(path, cache);
            reason
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_untrusted_directory_fails_the_cage() {
    let _one = alone();
    let (_guard, dir) = scratch("refused");
    let p = policy(&dir);
    assert!(refusal(&p, Path::new("relative")).contains("absolute"));
    let mut waived = p.clone();
    waived.waive.insert(HardDenyClass::TrustHandoff);
    assert!(refusal(&waived, &dir).contains("waives trust-handoff"));
    let store = dir.join("procage-profiles");
    assert!(!store.exists(), "refused before anything was made");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, PermissionsExt::from_mode(0o777)).unwrap();
    assert!(refusal(&p, &dir).contains("is open to"));
    std::fs::remove_dir(&store).unwrap();
    std::fs::create_dir(dir.join("real")).unwrap();
    std::os::unix::fs::symlink("real", &store).unwrap();
    assert!(refusal(&p, &dir).contains("symbolic link"));
}

/// A directory that cannot be written is no error: the cage compiles.
#[test]
fn a_read_only_directory_costs_a_compile() {
    let _one = alone();
    let (_guard, dir) = scratch("readonly");
    let cache = dir.join("cache");
    std::fs::create_dir(&cache).unwrap();
    std::fs::set_permissions(&cache, PermissionsExt::from_mode(0o500)).unwrap();
    for _ in 0..2 {
        let cage = cage(&policy(&dir), &cache).unwrap();
        assert!(cage.compiled());
        assert!(sh(&cage, "true").0);
    }
}

/// The option's documentation and the threat model say who must not be able
/// to write the directory, and that a digest does not keep them out.
#[test]
fn the_trust_boundary_is_documented() {
    let flat = |s: &str| {
        let lines = s.lines().map(|l| l.trim().trim_start_matches("///").trim());
        lines.collect::<Vec<_>>().join(" ")
    };
    let option = flat(include_str!("../src/options.rs"));
    assert!(option.contains("Who can write the directory decides what your runs may do."));
    assert!(option.contains("does not protect from a process that can write the directory"));
    assert!(option.contains("other sandboxes of your user"));
    let model = flat(include_str!("../THREAT_MODEL.md"));
    assert!(model.contains("no other sandbox of your user can write"));
}
