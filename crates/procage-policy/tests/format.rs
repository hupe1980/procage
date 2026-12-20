//! The data format: versioned, strict, round-tripping (feature `serde`).

#![cfg(feature = "serde")]

mod common;

use common::*;
use procage_policy::*;
use serde_json::{Value, json};

fn round_trip(policy: &Policy) -> Policy {
    let text = serde_json::to_string(policy).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn read(value: Value) -> Result<Policy, String> {
    serde_json::from_value(value).map_err(|e| e.to_string())
}

#[test]
fn reference_policies_round_trip() {
    for (name, policy) in reference_policies() {
        assert_eq!(round_trip(&policy), policy, "{name}");
    }
}

#[test]
fn non_utf8_paths_round_trip_as_bytes() {
    let mut p = Policy::default();
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Literal(AbsPath::new(&b"/\xff"[..]).unwrap()),
    ));
    let value = serde_json::to_value(&p).unwrap();
    assert_eq!(value["fs"][0]["target"], json!({"literal": [47, 255]}));
    assert_eq!(round_trip(&p), p);
    let text = serde_json::to_value(read_only()).unwrap();
    assert_eq!(text["fs"][0]["target"], json!({"subpath": "/work"}));
}

#[test]
fn the_documented_example_parses() {
    let doc = json!({
      "$schema": "https://example.org/procage-policy.schema.json",
      "version": 2,
      "fs": [{"access": "write", "target": {"subpath": "/work"}},
             {"access": "protect", "target": {"subpath": "/work/.git"}}],
      "net": {"proxy": ["crates.io", "*.crates.io"]},
      "workdir": "/work",
      "process": {"exec": "granted", "fork": true, "signals": "self-and-children"},
      "ipc": {"posix_shm": false, "sysv": false},
      "env": {"allowlist": ["PATH", "HOME"]},
      "limits": {"nproc": null, "cpu_seconds": null, "fsize_bytes": null, "nofile": 1024, "core_bytes": 0},
      "tty": "none",
      "waive": [],
      "grants": [{"name": "scratch", "access": "write"}],
      "seatbelt": null,
      "linux": null
    });
    let p = read(doc).unwrap();
    assert_eq!(p.fs.len(), 2);
    assert_eq!(p.grants[0].name.as_str(), "scratch");
    // Written before `lifetime` existed: the default applies.
    assert_eq!(p.process.lifetime, Lifetime::Run);
    assert_eq!(p.limits.nofile, Some(1024));
    assert_eq!(p.workdir, Some(AbsPath::new("/work").unwrap()));
    assert_eq!(
        p.net,
        Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"]).unwrap())
    );
    // `$schema` is read and ignored, and never written.
    let written = serde_json::to_value(&p).unwrap();
    assert!(written.get("$schema").is_none());
    assert_eq!(written["version"], 2);
    assert_eq!(
        written["net"],
        json!({"proxy": ["crates.io", "*.crates.io"]})
    );
    // Missing sections take the deny-everything defaults.
    assert_eq!(read(json!({"version": 2})).unwrap(), Policy::default());
}

#[test]
fn unknown_fields_are_refused() {
    let err = read(json!({"version": 2, "allow_everything": true})).unwrap_err();
    assert!(err.contains("allow_everything"), "{err}");
    let err = read(json!({"version": 2, "fs": [{"access": "read", "target": {"subpath": "/w"}, "except": []}]})).unwrap_err();
    assert!(err.contains("except"), "{err}");
    let err =
        read(json!({"version": 2, "net": {"proxy": {"http": 1, "socks": null}}})).unwrap_err();
    assert!(err.contains("list of allowlist entries"), "{err}");
    // No host: allows nothing (every flow is refused, or left to a decider).
    let none = read(json!({"version": 2, "net": {"proxy": []}})).unwrap();
    assert!(matches!(&none.net, procage_policy::Network::Proxy(a) if a.entries().count() == 0));
    let err = read(json!({"version": 2, "net": {"proxy": ["*"]}})).unwrap_err();
    assert!(err.contains("would allow too much"), "{err}");
    let err = read(json!({"version": 2, "$schema": 1})).unwrap_err();
    assert!(err.contains("expected a string"), "{err}");
}

#[test]
fn versions_other_than_two_are_refused() {
    let old = read(json!({"version": 1})).unwrap_err();
    assert!(
        old.contains("version 1 is not read") && old.contains("version 2"),
        "{old}"
    );
    // Whichever key comes first, the error names the change.
    let err =
        read(json!({"version": 1, "net": {"proxy": {"http": 3128, "socks": null}}})).unwrap_err();
    assert!(err.contains("version 2"), "{err}");
    assert!(
        read(json!({"version": 3}))
            .unwrap_err()
            .contains("unsupported policy format version 3")
    );
    assert!(read(json!({})).unwrap_err().contains("version"));
}

#[test]
fn the_schema_key_changes_no_digest_input() {
    for (name, policy) in reference_policies() {
        let mut value = serde_json::to_value(&policy).unwrap();
        let plain = value.clone();
        value["$schema"] = json!("https://example.org/schema.json");
        let read: Policy = serde_json::from_value(value).unwrap();
        assert_eq!(read, policy, "{name}");
        assert_eq!(serde_json::to_value(&read).unwrap(), plain, "{name}");
    }
}

#[test]
fn workdir_must_be_granted() {
    let mut p = Policy::default();
    p.workdir = Some(AbsPath::new("/work").unwrap());
    assert_eq!(
        p.validate(),
        Err(vec![PolicyError::Workdir {
            path: AbsPath::new("/work").unwrap()
        }])
    );
    p.fs.push(FsRule::tree(Access::Read, AbsPath::new("/").unwrap()));
    assert!(p.validate().is_ok());
    p.fs.push(FsRule::tree(Access::Hide, AbsPath::new("/work").unwrap()));
    assert!(p.validate().is_err());
    let preset = presets::agent_readonly(&AbsPath::new("/w").unwrap());
    assert_eq!(preset.workdir, Some(AbsPath::new("/w").unwrap()));
    assert!(preset.validate().is_ok());
}

#[test]
fn invalid_values_are_refused_with_the_constructor_message() {
    let cases = [
        (
            json!({"version": 2, "fs": [{"access": "read", "target": {"subpath": "work"}}]}),
            "not absolute",
        ),
        (
            json!({"version": 2, "fs": [{"access": "read", "target": {"subpath": "/a/../b"}}]}),
            "'..'",
        ),
        (
            json!({"version": 2, "fs": [{"access": "read", "target": {"glob": "/a/[b]"}}]}),
            "unsupported syntax",
        ),
        (
            json!({"version": 2, "waive": ["no-such-class"]}),
            "unknown hard-deny class",
        ),
        (
            json!({"version": 2, "grants": [{"name": "a b", "access": "read"}]}),
            "invalid grant name",
        ),
        (
            json!({"version": 2, "net": {"loopback": {"list": [0]}}}),
            "invalid port",
        ),
        (
            json!({"version": 2, "seatbelt": {"rules": [{"effect": "allow", "ops": ["default"], "filters": []}]}}),
            "unknown Seatbelt operation",
        ),
        (
            json!({"version": 2, "seatbelt": {"rules": [{"effect": "allow", "ops": ["x) (with no-sandbox"], "filters": []}]}}),
            "unknown Seatbelt operation",
        ),
    ];
    for (doc, needle) in cases {
        let err = read(doc.clone()).unwrap_err();
        assert!(err.contains(needle), "{doc}: {err}");
    }
}

/// Changes one random leaf or key of a JSON document.
fn mutate(value: &mut Value, rng: &mut Rng) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            let keys: Vec<String> = map.keys().cloned().collect();
            let key = rng.pick(&keys).clone();
            if rng.chance(10) {
                let v = map.remove(&key).unwrap();
                map.insert(format!("{key}x"), v);
            } else {
                mutate(map.get_mut(&key).unwrap(), rng);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            let i = rng.below(items.len());
            mutate(&mut items[i], rng);
        }
        other => {
            *other = match rng.below(7) {
                0 => json!(null),
                1 => json!(rng.next_u64() % 70_000),
                2 => json!(String::from_utf8_lossy(&rng.nasty_bytes(8))),
                3 => json!(rng.nasty_text(8)),
                4 => json!([1, "x"]),
                5 => json!({"literal": "/x"}),
                _ => json!(true),
            }
        }
    }
}

#[test]
fn mutated_documents_never_panic_and_accepted_ones_round_trip() {
    let mut rng = Rng::new(1234);
    let docs: Vec<Value> = reference_policies()
        .into_iter()
        .map(|(_, p)| serde_json::to_value(p).unwrap())
        .collect();
    let mut accepted = 0;
    for _ in 0..CASES {
        let mut doc = rng.pick(&docs).clone();
        for _ in 0..1 + rng.below(3) {
            mutate(&mut doc, &mut rng);
        }
        if let Ok(policy) = serde_json::from_value::<Policy>(doc) {
            accepted += 1;
            assert_eq!(round_trip(&policy), policy);
            for target in [
                Target::MacOs,
                Target::Linux {
                    tier: Tier::T2,
                    landlock_abi: 6,
                },
            ] {
                let _ = lower(&policy, target, &LowerOptions::default());
            }
        }
    }
    assert!(
        accepted > 100,
        "only {accepted} mutated documents were accepted"
    );
}

#[test]
fn lifetime_is_kebab_case() {
    let mut p = Policy::default();
    p.process.fork = true;
    p.process.lifetime = Lifetime::Tree;
    let value = serde_json::to_value(&p).unwrap();
    assert_eq!(value["process"]["lifetime"], json!("tree"));
    assert_eq!(round_trip(&p), p);
    let mut doc = value;
    doc["process"]["lifetime"] = json!("forever");
    assert!(read(doc).is_err());
}

#[test]
fn same_user_signals_have_a_kebab_name() {
    let mut p = Policy::default();
    p.process.signals = Signals::SameUser;
    let value = serde_json::to_value(&p).unwrap();
    assert_eq!(value["process"]["signals"], json!("same-user"));
    assert_eq!(round_trip(&p), p);
}

/// The approximations a policy accepts are written by construct name, only
/// when there are some (a policy without them keeps its document and digest
/// input), and an unknown name is refused.
#[test]
fn accept_is_written_by_name_and_only_when_set() {
    let w = AbsPath::new("/work").unwrap();
    let minimal = presets::minimal();
    let text = serde_json::to_value(&minimal).unwrap();
    assert!(text.get("accept").is_none(), "{text}");
    let readonly = presets::agent_readonly(&w);
    let text = serde_json::to_value(&readonly).unwrap();
    assert_eq!(text["accept"], json!(["grant-tmpdir"]));
    assert_eq!(round_trip(&readonly), readonly);
    let err = read(json!({"version": 2, "accept": ["no-such-construct"]})).unwrap_err();
    assert!(err.contains("no-such-construct"), "{err}");
}

/// The syscall allowlist reads and writes as written: groups stay groups,
/// every layer field may be left out, and an unknown call is refused.
#[test]
fn the_syscall_allowlist_round_trips_as_written() {
    let p = read(json!({
        "version": 2,
        "linux": { "syscalls_allow": ["@renderer", "socket", "@startup"] }
    }))
    .unwrap();
    let layer = p.linux.as_ref().unwrap();
    assert!(layer.syscalls_deny.is_empty() && layer.landlock_extra.is_empty());
    let value = serde_json::to_value(&p).unwrap();
    assert_eq!(
        value["linux"]["syscalls_allow"],
        json!(["@renderer", "socket", "@startup"])
    );
    assert_eq!(round_trip(&p), p);
    let calls = layer.syscalls_allow.as_ref().unwrap().calls();
    assert!(calls.contains(&linux::Syscall::Socket));
    for bad in ["opneat", "@everything", "SOCKET"] {
        let e = read(json!({ "version": 2, "linux": { "syscalls_allow": [bad] } })).unwrap_err();
        assert!(e.contains(bad), "{e}");
    }
    let e =
        read(json!({ "version": 2, "linux": { "syscalls_deny": ["acct", "nope"] } })).unwrap_err();
    assert!(e.contains("nope"), "{e}");
    let none = read(json!({ "version": 2, "linux": {} })).unwrap();
    assert_eq!(none.linux.unwrap().syscalls_allow, None);
}
