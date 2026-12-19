//! The policy JSON Schema against the library's reader, in both directions
//! (spec 059, FR-014, SR-009): what the library writes validates; what the
//! schema refuses, the reader refuses; every field and version is covered.

#[path = "../../procage-policy/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;
#[path = "support/stability.rs"]
mod stability;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use boon::{Compiler, SchemaIndex, Schemas};
use procage_policy::{AbsPath, Construct, HardDenyClass, Policy, presets, seatbelt::Operation};
use serde_json::{Value, json};

const V2_ID: &str = "https://hupe1980.github.io/procage/schema/policy-v2.json";
const UMBRELLA_ID: &str = "https://hupe1980.github.io/procage/schema/policy.json";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn v2() -> Value {
    read_json(&dir().join("schema/policy-v2.json"))
}

fn umbrella() -> Value {
    read_json(&dir().join("schema/policy.json"))
}

/// The umbrella schema with the version schemas registered by `$id`.
struct Validator {
    schemas: Schemas,
    index: SchemaIndex,
}

impl Validator {
    fn files() -> Validator {
        let mut compiler = Compiler::new();
        compiler.add_resource(V2_ID, v2()).unwrap();
        compiler.add_resource(UMBRELLA_ID, umbrella()).unwrap();
        let mut schemas = Schemas::new();
        let index = compiler.compile(UMBRELLA_ID, &mut schemas).unwrap();
        Validator { schemas, index }
    }

    fn of(schema: Value) -> Validator {
        let mut compiler = Compiler::new();
        compiler.add_resource("urn:procage:test", schema).unwrap();
        let mut schemas = Schemas::new();
        let index = compiler.compile("urn:procage:test", &mut schemas).unwrap();
        Validator { schemas, index }
    }

    fn valid(&self, doc: &Value) -> Result<(), String> {
        self.schemas
            .validate(doc, self.index)
            .map_err(|e| format!("{e:#}"))
    }
}

/// The reader, then validation: the library's whole answer.
fn reader(doc: &Value) -> Result<Policy, String> {
    let policy: Policy = serde_json::from_value(doc.clone()).map_err(|e| e.to_string())?;
    policy.validate().map_err(|e| format!("{e:?}"))?;
    Ok(policy)
}

fn every_preset() -> Vec<(String, Policy)> {
    let w = AbsPath::new("/w").unwrap();
    use presets::*;
    vec![
        ("minimal".into(), minimal()),
        ("agent_readonly".into(), agent_readonly(&w)),
        ("agent_workspace".into(), agent_workspace(&w)),
        ("build".into(), build(&w)),
    ]
}

fn fixtures(kind: &str) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> =
        std::fs::read_dir(dir().join("tests/cli/fixtures").join(kind))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .map(|p| {
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    read_json(&p),
                )
            })
            .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!out.is_empty(), "no {kind} fixtures");
    out
}

#[test]
fn every_policy_the_library_writes_validates() {
    let v = Validator::files();
    let mut written = every_preset();
    written.extend(common::reference_policies());
    for (name, policy) in written {
        let doc = serde_json::to_value(&policy).unwrap();
        v.valid(&doc)
            .unwrap_or_else(|e| panic!("{name}: {e}\n{doc:#}"));
        // With `$schema`, as an editor writes it.
        let mut with = doc.clone();
        with["$schema"] = json!(UMBRELLA_ID);
        v.valid(&with)
            .unwrap_or_else(|e| panic!("{name} with $schema: {e}"));
    }
}

#[test]
fn valid_fixtures_pass_both() {
    let v = Validator::files();
    for (name, doc) in fixtures("valid") {
        v.valid(&doc).unwrap_or_else(|e| panic!("{name}: {e}"));
        let policy = reader(&doc).unwrap_or_else(|e| panic!("{name}: {e}"));
        // What the reader accepted is written back without `$schema`, and
        // that validates too.
        let back = serde_json::to_value(&policy).unwrap();
        assert!(back.get("$schema").is_none(), "{name}");
        v.valid(&back)
            .unwrap_or_else(|e| panic!("{name} written back: {e}"));
    }
}

#[test]
fn invalid_fixtures_fail_both() {
    let v = Validator::files();
    for (name, doc) in fixtures("invalid") {
        assert!(v.valid(&doc).is_err(), "{name}: the schema accepts it");
        assert!(reader(&doc).is_err(), "{name}: the reader accepts it");
    }
}

/// Changes one random leaf or key.
fn mutate(value: &mut Value, rng: &mut common::Rng) {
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
            *other = match rng.below(8) {
                0 => json!(null),
                1 => json!(rng.next_u64() % 70_000),
                2 => json!(String::from_utf8_lossy(&rng.nasty_bytes(8))),
                3 => json!(rng.nasty_text(8)),
                4 => json!([1, "x"]),
                5 => json!({"literal": "/x"}),
                6 => json!("/a/b"),
                _ => json!(true),
            }
        }
    }
}

/// Documents the reader accepts are documents the schema accepts: the
/// schema is never stricter than the reader on what the library reads.
#[test]
fn mutated_documents_the_reader_accepts_validate() {
    let v = Validator::files();
    let mut rng = common::Rng::new(59);
    let docs: Vec<Value> = common::reference_policies()
        .into_iter()
        .chain(every_preset())
        .map(|(_, p)| serde_json::to_value(p).unwrap())
        .collect();
    let (mut accepted, mut both_refused) = (0, 0);
    for _ in 0..common::CASES {
        let mut doc = rng.pick(&docs).clone();
        for _ in 0..1 + rng.below(3) {
            mutate(&mut doc, &mut rng);
        }
        match serde_json::from_value::<Policy>(doc.clone()) {
            Ok(_) => {
                accepted += 1;
                v.valid(&doc).unwrap_or_else(|e| {
                    panic!("the reader accepts, the schema refuses: {e}\n{doc}")
                });
            }
            Err(_) => both_refused += usize::from(v.valid(&doc).is_err()),
        }
    }
    assert!(accepted > 100, "only {accepted} accepted");
    assert!(both_refused > 100, "only {both_refused} refused by both");
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

/// The schema names exactly the fields the writer writes (and `$schema`).
#[test]
fn the_schema_names_every_field_and_no_other() {
    let schema = v2();
    let mut written = BTreeSet::new();
    let (mut process, mut ipc, mut limits) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (_, p) in common::reference_policies()
        .into_iter()
        .chain(every_preset())
    {
        let doc = serde_json::to_value(&p).unwrap();
        written.extend(keys(&doc));
        process.extend(keys(&doc["process"]));
        ipc.extend(keys(&doc["ipc"]));
        limits.extend(keys(&doc["limits"]));
    }
    written.insert("$schema".into());
    assert_eq!(keys(&schema["properties"]), written);
    let defs = &schema["$defs"];
    assert_eq!(keys(&defs["process"]["properties"]), process);
    assert_eq!(keys(&defs["ipc"]["properties"]), ipc);
    assert_eq!(keys(&defs["limits"]["properties"]), limits);
}

/// The closed sets are the library's.
#[test]
fn the_names_are_the_librarys() {
    let defs = &v2()["$defs"];
    let names = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    };
    let constructs: Vec<String> = Construct::ALL
        .iter()
        .map(|c| c.as_str().to_string())
        .collect();
    assert_eq!(names(&defs["construct"]["enum"]), constructs);
    let classes: Vec<String> = HardDenyClass::ALL.iter().map(|c| c.to_string()).collect();
    assert_eq!(names(&defs["class"]["enum"]), classes);
    let ops: Vec<String> = Operation::ALL
        .iter()
        .map(|o| o.as_str().to_string())
        .collect();
    assert_eq!(
        names(&defs["seatbelt_rule"]["properties"]["ops"]["items"]["enum"]),
        ops
    );
}

/// The reader accepts exactly the versions the stability page states.
#[test]
fn the_readers_accept_the_versions_the_stability_page_states() {
    let policy = stability::version("Policy JSON");
    let receipt = stability::version("Receipt JSON");
    for version in 0..=9u64 {
        let read = serde_json::from_value::<Policy>(json!({"version": version})).is_ok();
        assert_eq!(read, version == policy, "policy version {version}");
        let text = json!({"version": version}).to_string();
        let newer = matches!(
            procage::receipt::Receipt::from_json(&text),
            Err(procage::receipt::ReceiptError::UnsupportedVersion(_))
        );
        assert_eq!(newer, version != receipt, "receipt version {version}");
    }
}

/// Every version the reader accepts has a schema, and no other.
#[test]
fn every_version_the_reader_reads_has_a_schema() {
    let umbrella = umbrella();
    let covered: Vec<u64> = umbrella["properties"]["version"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    let v = Validator::files();
    for version in 0..=20u64 {
        let doc = json!({"version": version});
        let read = serde_json::from_value::<Policy>(doc.clone()).is_ok();
        assert_eq!(read, covered.contains(&version), "version {version}");
        assert_eq!(read, v.valid(&doc).is_ok(), "version {version}");
        if read {
            assert!(
                dir()
                    .join(format!("schema/policy-v{version}.json"))
                    .exists(),
                "no schema file for version {version}"
            );
        }
    }
}

/// `procage schema` prints a bundle that validates without fetching
/// anything, and `procage schema 2` prints the file.
#[test]
fn the_printed_bundle_validates_offline() {
    let exe = env!("CARGO_BIN_EXE_procage");
    let out = Command::new(exe).arg("schema").output().unwrap();
    assert!(out.status.success());
    let bundled: Value = serde_json::from_slice(&out.stdout).unwrap();
    let v = Validator::of(bundled);
    for (name, policy) in every_preset() {
        v.valid(&serde_json::to_value(&policy).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for (name, doc) in fixtures("invalid") {
        assert!(v.valid(&doc).is_err(), "{name}");
    }
    let out = Command::new(exe).args(["schema", "2"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        std::fs::read(dir().join("schema/policy-v2.json")).unwrap()
    );
    let out = Command::new(exe).args(["schema", "1"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// The site serves the same files at the schemas' `$id`.
#[test]
fn the_site_serves_the_same_files() {
    for name in ["policy-v2.json", "policy.json"] {
        let site = dir().join("../../site/static/schema").join(name);
        assert_eq!(
            std::fs::read(&site).unwrap_or_else(|e| panic!("{}: {e}", site.display())),
            std::fs::read(dir().join("schema").join(name)).unwrap(),
            "{name}: site/static/schema differs from crates/procage/schema"
        );
    }
    assert_eq!(v2()["$id"], json!(V2_ID));
    assert_eq!(umbrella()["$id"], json!(UMBRELLA_ID));
}
