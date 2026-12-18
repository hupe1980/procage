//! The presets (every version) and the data-driven class lists are frozen: their lowered
//! macOS profiles (workspace `/work`) are pinned as fixtures.

mod common;

use procage_policy::presets::{self, agent_readonly, agent_workspace, build, minimal};
use procage_policy::*;

/// Compares a preset's profile with its fixture. With `PROCAGE_BLESS=1` the
/// fixture is rewritten instead; review the diff: a frozen preset may only
/// ever tighten, with a Security entry in the changelog.
fn pinned(file: &str, actual: &str, fixture: &str) {
    if std::env::var_os("PROCAGE_BLESS").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/presets")
            .join(file);
        std::fs::write(path, actual).unwrap();
        return;
    }
    assert_eq!(actual, fixture, "preset {file} changed");
}

fn profile(p: &Policy) -> String {
    match lower(p, Target::MacOs, &LowerOptions::default()) {
        Ok(Plan::Seatbelt(plan)) => plan.profile,
        other => panic!("{other:?}"),
    }
}

fn all() -> Vec<(&'static str, Policy)> {
    let w = AbsPath::new("/work").unwrap();
    vec![
        ("minimal", minimal::v1()),
        ("agent_readonly", agent_readonly::v1(&w)),
        ("agent_workspace", agent_workspace::v1(&w)),
        ("build", build::v1(&w)),
    ]
}

#[test]
fn every_preset_is_pinned() {
    let fixtures = [
        include_str!("fixtures/presets/minimal-v1.sb"),
        include_str!("fixtures/presets/agent_readonly-v1.sb"),
        include_str!("fixtures/presets/agent_workspace-v1.sb"),
        include_str!("fixtures/presets/build-v1.sb"),
    ];
    for ((name, policy), fixture) in all().into_iter().zip(fixtures) {
        pinned(&format!("{name}-v1.sb"), &profile(&policy), fixture);
    }
}

#[test]
fn presets_carry_their_tag_and_the_full_tier() {
    for (name, policy) in all() {
        assert_eq!(
            policy.preset,
            Some(PresetTag {
                name: name.into(),
                version: 1
            })
        );
        assert_eq!(policy.base, Base::V1);
        assert!(policy.waive.is_empty(), "{name} waives a class");
        for class in [
            HardDenyClass::Secrets,
            HardDenyClass::TrustHandoff,
            HardDenyClass::Persistence,
        ] {
            assert!(!presets::patterns(class).is_empty());
        }
    }
}

#[test]
fn the_class_lists_are_pinned() {
    assert_eq!(presets::SECRETS_HOME.len(), 20);
    assert_eq!(presets::HANDOFF_ANYWHERE.len(), 20);
    assert_eq!(
        presets::HANDOFF_HOME,
        [".cargo/bin", ".local/bin", ".ssh/config"]
    );
    assert_eq!(
        presets::PERSISTENCE_SYSTEM,
        ["/Library/LaunchAgents", "/Library/LaunchDaemons"]
    );
    let lines = profile(&minimal::v1());
    for (needle, class) in [
        (r#"\\.[sS][sS][hH](/.*)?$"#, "secrets"),
        (
            r#"\\.[gG][iI][tT]/[hH][oO][oO][kK][sS](/.*)?$"#,
            "trust-handoff",
        ),
        (
            r#"[lL][aA][uU][nN][cC][hH][aA][gG][eE][nN][tT][sS](/.*)?$"#,
            "persistence",
        ),
        (
            r#"(deny file-write-unlink (regex "^/(.*/)?\\.[gG][iI][tT]$"))"#,
            "git dir",
        ),
    ] {
        assert!(lines.contains(needle), "{class} pattern missing");
    }
}

#[test]
fn the_linux_class_lists_are_pinned() {
    assert_eq!(presets::LINUX_HOMES, ["/home/*", "/root"]);
    assert_eq!(
        presets::SECRETS_HOME_LINUX,
        [
            ".aws",
            ".cargo/credentials.toml",
            ".config/BraveSoftware",
            ".config/chromium",
            ".config/gcloud",
            ".config/gh",
            ".config/google-chrome",
            ".config/microsoft-edge",
            ".docker/config.json",
            ".git-credentials",
            ".gnupg",
            ".kube",
            ".local/share/keyrings",
            ".mozilla",
            ".netrc",
            ".password-store",
            ".pypirc",
            ".ssh",
        ]
    );
    assert_eq!(
        presets::PERSISTENCE_HOME_LINUX,
        [
            ".config/autostart",
            ".config/systemd/user",
            ".local/share/systemd/user"
        ]
    );
    assert_eq!(
        presets::PERSISTENCE_SYSTEM_LINUX,
        [
            "/etc/cron.d",
            "/etc/systemd/system",
            "/etc/xdg/autostart",
            "/var/spool/cron"
        ]
    );
    let secrets = presets::linux_class_paths(HardDenyClass::Secrets).unwrap();
    assert!(secrets.hide && !secrets.pin_git && secrets.anywhere.is_empty());
    let handoff = presets::linux_class_paths(HardDenyClass::TrustHandoff).unwrap();
    assert!(!handoff.hide && handoff.pin_git);
    assert_eq!(handoff.anywhere.len(), presets::HANDOFF_ANYWHERE.len());
    assert_eq!(handoff.home, presets::HANDOFF_HOME);
    let persistence = presets::linux_class_paths(HardDenyClass::Persistence).unwrap();
    assert_eq!(persistence.system.len(), 4);
    assert!(presets::linux_class_paths(HardDenyClass::Privilege).is_none());
    // The T1 plan of a preset carries every class in force.
    let ws = AbsPath::new("/work").unwrap();
    let options = LowerOptions::default()
        .allow(Construct::HdSecrets)
        .allow(Construct::HdTrustHandoff)
        .allow(Construct::HdPersistence);
    let t1 = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 8,
    };
    let Plan::Linux(plan) = lower(&agent_workspace::v1(&ws), t1, &options).unwrap() else {
        panic!("a Linux plan");
    };
    let classes: Vec<_> = plan.classes.iter().map(|c| c.class).collect();
    assert_eq!(
        classes,
        [
            HardDenyClass::Secrets,
            HardDenyClass::TrustHandoff,
            HardDenyClass::Persistence
        ]
    );
}

#[cfg(feature = "serde")]
#[test]
fn presets_round_trip_with_their_tag() {
    for (name, policy) in all() {
        let text = serde_json::to_string(&policy).unwrap();
        assert!(
            text.contains(&format!(r#""preset":{{"name":"{name}","version":1}}"#)),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Policy>(&text).unwrap(), policy);
    }
}

#[test]
fn presets_keep_descendants_in_the_run() {
    for (name, policy) in all() {
        assert_eq!(policy.process.lifetime, Lifetime::Run, "{name}");
    }
}

fn all_v2() -> Vec<(&'static str, Policy)> {
    let w = AbsPath::new("/work").unwrap();
    vec![
        ("minimal", minimal::v2()),
        ("agent_readonly", agent_readonly::v2(&w)),
        ("agent_workspace", agent_workspace::v2(&w)),
        ("build", build::v2(&w)),
    ]
}

#[test]
fn every_v2_preset_is_pinned() {
    let fixtures = [
        include_str!("fixtures/presets/minimal-v2.sb"),
        include_str!("fixtures/presets/agent_readonly-v2.sb"),
        include_str!("fixtures/presets/agent_workspace-v2.sb"),
        include_str!("fixtures/presets/build-v2.sb"),
    ];
    for ((name, policy), fixture) in all_v2().into_iter().zip(fixtures) {
        pinned(&format!("{name}-v2.sb"), &profile(&policy), fixture);
    }
}

/// Version 2 is version 1 on base V2 (and `build` with workspace sockets).
#[test]
fn v2_presets_differ_from_v1_only_by_the_base_and_sockets() {
    for ((name, v1), (_, v2)) in all().into_iter().zip(all_v2()) {
        assert_eq!(
            v2.preset,
            Some(PresetTag {
                name: name.into(),
                version: 2
            })
        );
        assert_eq!(v2.base, Base::V2);
        assert_eq!(v2.process.lifetime, Lifetime::Run, "{name}");
        let mut same = v2.clone();
        same.base = Base::V1;
        same.preset = v1.preset.clone();
        if name == "build" {
            assert_eq!(same.ipc.unix_sockets, [AbsPath::new("/work").unwrap()]);
            same.ipc.unix_sockets.clear();
        }
        assert_eq!(same, v1, "{name}");
    }
}

fn all_v3() -> Vec<(&'static str, Policy)> {
    let w = AbsPath::new("/work").unwrap();
    vec![
        ("minimal", minimal::v3()),
        ("agent_readonly", agent_readonly::v3(&w)),
        ("agent_workspace", agent_workspace::v3(&w)),
        ("build", build::v3(&w)),
    ]
}

#[test]
fn every_v3_preset_is_pinned() {
    let fixtures = [
        include_str!("fixtures/presets/minimal-v3.sb"),
        include_str!("fixtures/presets/agent_readonly-v3.sb"),
        include_str!("fixtures/presets/agent_workspace-v3.sb"),
        include_str!("fixtures/presets/build-v3.sb"),
    ];
    for ((name, policy), fixture) in all_v3().into_iter().zip(fixtures) {
        pinned(&format!("{name}-v3.sb"), &profile(&policy), fixture);
    }
}

/// Version 3 is version 2 on base V3.
#[test]
fn v3_presets_differ_from_v2_only_by_the_base() {
    for ((name, v2), (_, v3)) in all_v2().into_iter().zip(all_v3()) {
        assert_eq!(
            v3.preset,
            Some(PresetTag {
                name: name.into(),
                version: 3
            })
        );
        assert_eq!(v3.base, Base::V3);
        let mut same = v3.clone();
        same.base = Base::V2;
        same.preset = v2.preset.clone();
        assert_eq!(same, v2, "{name}");
    }
}

fn all_v4() -> Vec<(&'static str, Policy)> {
    let w = AbsPath::new("/work").unwrap();
    vec![
        ("minimal", minimal::v4()),
        ("agent_readonly", agent_readonly::v4(&w)),
        ("agent_workspace", agent_workspace::v4(&w)),
        ("build", build::v4(&w)),
    ]
}

#[test]
fn every_v4_preset_is_pinned() {
    let fixtures = [
        include_str!("fixtures/presets/minimal-v4.sb"),
        include_str!("fixtures/presets/agent_readonly-v4.sb"),
        include_str!("fixtures/presets/agent_workspace-v4.sb"),
        include_str!("fixtures/presets/build-v4.sb"),
    ];
    for ((name, policy), fixture) in all_v4().into_iter().zip(fixtures) {
        pinned(&format!("{name}-v4.sb"), &profile(&policy), fixture);
    }
}

/// Version 4 is version 3 on base V4.
#[test]
fn v4_presets_differ_from_v3_only_by_the_base() {
    for ((name, v3), (_, v4)) in all_v3().into_iter().zip(all_v4()) {
        assert_eq!(
            v4.preset,
            Some(PresetTag {
                name: name.into(),
                version: 4
            })
        );
        assert_eq!(v4.base, Base::V4);
        let mut same = v4.clone();
        same.base = Base::V3;
        same.preset = v3.preset.clone();
        assert_eq!(same, v3, "{name}");
    }
}

/// Each preset version N is on base VN.
#[test]
fn preset_versions_name_their_base() {
    let bases = [Base::V1, Base::V2, Base::V3, Base::V4];
    for (i, list) in [all(), all_v2(), all_v3(), all_v4()]
        .into_iter()
        .enumerate()
    {
        for (name, p) in list {
            assert_eq!(p.base, bases[i], "{name}");
            assert_eq!(p.preset.unwrap().version as usize, i + 1, "{name}");
        }
    }
}

/// No preset version reaches other processes' `/proc` entries on Linux, so
/// none needs `proc-other-processes`.
#[test]
fn presets_do_not_reach_other_processes_on_linux() {
    for (name, p) in all()
        .into_iter()
        .chain(all_v2())
        .chain(all_v3())
        .chain(all_v4())
    {
        for tier in [Tier::T1, Tier::T2] {
            let target = Target::Linux {
                tier,
                landlock_abi: 8,
            };
            let named = match lower(&p, target, &LowerOptions::default()) {
                Ok(Plan::Linux(plan)) => plan
                    .degradations
                    .iter()
                    .any(|d| d.construct == Construct::ProcOtherProcesses),
                Err(LowerError::Gaps(gaps)) => gaps
                    .iter()
                    .any(|g| g.construct == Construct::ProcOtherProcesses),
                other => panic!("{name} {tier}: {other:?}"),
            };
            assert!(!named, "{name} {tier}");
        }
    }
}
