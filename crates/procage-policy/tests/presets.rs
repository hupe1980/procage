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
    // Trust-handoff list version 2: version 1 plus the added entries.
    assert_eq!(presets::HANDOFF_ANYWHERE.len(), 20 + 55);
    assert_eq!(
        presets::HANDOFF_HOME,
        [
            ".cargo/bin",
            ".local/bin",
            ".ssh/config",
            ".codeium/windsurf/hooks.json",
            ".codeium/windsurf/mcp_config.json",
            ".config/devin/config.json",
            ".config/devin/mcp_config.json",
            ".config/fish",
            ".config/git",
            ".config/husky",
            ".config/opencode/config.json",
            ".config/opencode/opencode.json",
            ".config/opencode/opencode.jsonc",
            ".config/opencode/plugin",
            ".config/opencode/plugins",
            ".config/zed",
            ".copilot/config.json",
            ".copilot/hooks",
            ".copilot/installed-plugins",
            ".copilot/mcp-config.json",
            ".copilot/settings.json",
        ]
    );
    let mut sorted = presets::HANDOFF_ANYWHERE.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), presets::HANDOFF_ANYWHERE.len(), "a duplicate");
    assert_eq!(
        presets::HANDOFF_GIT_ENTRIES,
        [
            ".git",
            ".git/modules",
            ".git/modules/*",
            ".git/modules/**/modules/*",
            ".git/worktrees",
            ".git/worktrees/*",
        ]
    );
    assert_eq!(presets::HANDOFF_GIT_CONTROL.len(), 8);
    assert_eq!(
        presets::PERSISTENCE_SYSTEM,
        ["/Library/LaunchAgents", "/Library/LaunchDaemons"]
    );
    let lines = profile(&minimal::v1());
    // The trust-handoff names are joined into alternations below the
    // libsandbox string limit.
    assert!(lines.contains(r#"(regex "^/(.*/)?(\\.[bB][aA][sS][hH]"#));
    for regex in lines.split("(regex \"").skip(1) {
        let text = regex.split("\")").next().unwrap();
        assert!(text.len() < 1024, "a regex libsandbox refuses: {text}");
    }
    for (needle, class) in [
        (r#"\\.[sS][sS][hH](/.*)?$"#, "secrets"),
        (r#"|\\.[gG][iI][tT]/[hH][oO][oO][kK][sS]|"#, "trust-handoff"),
        (
            r#"[lL][aA][uU][nN][cC][hH][aA][gG][eE][nN][tT][sS](/.*)?$"#,
            "persistence",
        ),
        (r#"(regex "^/(.*/)?(\\.[gG][iI][tT]|"#, "git entry"),
        (
            r#"|\\.[gG][iI][tT]/[wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]*)$")"#,
            "worktree entry",
        ),
        (
            r#"[mM][oO][dD][uU][lL][eE][sS]/(.*/)?[cC][oO][mM][mM][oO][nN][dD][iI][rR]|"#,
            "submodule control file",
        ),
        (r#"\\.[hH][uU][sS][kK][yY])(/.*)?"#, "hook manager"),
        (
            r#"/[uU][sS][eE][rR][sS]/[^/]*/\\.[cC][oO][nN][fF][iI][gG]/[gG][iI][tT]|"#,
            "home git config",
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
        same.accept.clear();
        assert_eq!(same, v3, "{name}");
    }
}

/// Presets v4 that declare the `tmpdir` grant accept exactly the tmpdir
/// approximation, by name, in the policy; earlier versions accept nothing.
#[test]
fn v4_presets_accept_only_the_tmpdir_approximation() {
    for (name, p) in all_v4() {
        let tmpdir = p.grants.iter().any(|g| g.name.as_str() == TMPDIR_GRANT);
        let expected: std::collections::BTreeSet<Construct> = tmpdir
            .then_some(Construct::GrantTmpdir)
            .into_iter()
            .collect();
        assert_eq!(p.accept, expected, "{name}");
    }
    for (name, p) in all().into_iter().chain(all_v2()).chain(all_v3()) {
        assert!(p.accept.is_empty(), "{name}");
    }
}

fn linux(tier: Tier, landlock_abi: u8) -> Target {
    Target::Linux { tier, landlock_abi }
}

/// The read-only preset builds a cage on both Linux tiers without options:
/// the only approximation is the one it accepts by name, the run's own
/// temporary directory, recorded with the plan. Version 3 accepts nothing
/// and stays a gap, as it was released.
#[test]
fn the_readonly_preset_v4_lowers_on_every_linux_tier() {
    let w = AbsPath::new("/work").unwrap();
    for target in [
        linux(Tier::T1, 6),
        linux(Tier::T1, 8),
        linux(Tier::T2, 6),
        linux(Tier::T2, 8),
    ] {
        let plan = match lower(&agent_readonly::v4(&w), target, &LowerOptions::default()) {
            Ok(Plan::Linux(plan)) => plan,
            other => panic!("{target}: {other:?}"),
        };
        let accepted: Vec<Construct> = plan.degradations.iter().map(|d| d.construct).collect();
        assert_eq!(accepted, [Construct::GrantTmpdir], "{target}");
        let Err(LowerError::Gaps(gaps)) =
            lower(&agent_readonly::v3(&w), target, &LowerOptions::default())
        else {
            panic!("{target}: v3 accepts nothing");
        };
        assert!(
            gaps.iter().any(|g| matches!(
                g.construct,
                Construct::HdTrustHandoff | Construct::GrantTmpdir
            )),
            "{gaps:?}"
        );
    }
    // On macOS the class holds in the temporary directory too: nothing is
    // approximated.
    let Ok(plan) = lower(
        &agent_readonly::v4(&w),
        Target::MacOs,
        &LowerOptions::default(),
    ) else {
        panic!("a macOS plan");
    };
    assert!(plan.degradations().is_empty());
}

/// Without the policy's acceptance the tmpdir approximation is a gap whose
/// message names both ways to accept it; with the trust-handoff class
/// waived there is nothing to approximate.
#[test]
fn the_tmpdir_approximation_is_a_named_gap() {
    let w = AbsPath::new("/work").unwrap();
    let mut policy = agent_readonly::v4(&w);
    policy.accept.clear();
    for target in [linux(Tier::T1, 8), linux(Tier::T2, 8)] {
        let Err(LowerError::Gaps(gaps)) = lower(&policy, target, &LowerOptions::default()) else {
            panic!("{target}: expected a gap");
        };
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0].construct, Construct::GrantTmpdir);
        let text = gaps[0].to_string();
        assert!(
            text.contains("`accept`") && text.contains("grant-tmpdir"),
            "{text}"
        );
        let options = LowerOptions::default().allow(Construct::GrantTmpdir);
        assert!(lower(&policy, target, &options).is_ok(), "{target}");
    }
    policy.waive.insert(HardDenyClass::TrustHandoff);
    let Ok(Plan::Linux(plan)) = lower(&policy, linux(Tier::T2, 8), &LowerOptions::default()) else {
        panic!("a Linux plan");
    };
    assert!(plan.degradations.is_empty());
}

/// A writable workspace still reaches the trust-handoff class: the tmpdir
/// acceptance does not carry over. On T1 it is the spawn-snapshot
/// approximation; on T2 it is unsupported, and the message names the ways
/// out.
#[test]
fn the_tmpdir_acceptance_does_not_cover_a_writable_workspace() {
    let w = AbsPath::new("/work").unwrap();
    let policy = agent_workspace::v4(&w);
    let gaps = |target| match lower(&policy, target, &LowerOptions::default()) {
        Err(LowerError::Gaps(gaps)) => gaps,
        other => panic!("{target}: {other:?}"),
    };
    let t1 = gaps(linux(Tier::T1, 8));
    assert!(
        t1.iter()
            .any(|g| g.construct == Construct::HdTrustHandoff && g.kind == GapKind::Approximation),
        "{t1:?}"
    );
    assert!(
        t1.iter().all(|g| g.construct != Construct::GrantTmpdir),
        "{t1:?}"
    );
    let t2 = gaps(linux(Tier::T2, 8));
    let handoff = t2
        .iter()
        .find(|g| g.construct == Construct::HdTrustHandoff)
        .expect("a trust-handoff gap");
    assert_eq!(handoff.kind, GapKind::Unsupported);
    let text = handoff.to_string();
    assert!(text.contains("tier T1") && text.contains("waive"), "{text}");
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

/// Waiving `trust-handoff` removes exactly the class's two rules (the names
/// and the git entries) and nothing else.
#[test]
fn the_trust_handoff_waiver_removes_exactly_the_class() {
    let w = AbsPath::new("/work").unwrap();
    let full = agent_workspace::v3(&w);
    let mut waived = full.clone();
    waived.waive.insert(HardDenyClass::TrustHandoff);
    let (full, waived) = (profile(&full), profile(&waived));
    let full: Vec<&str> = full.lines().collect();
    let waived: Vec<&str> = waived.lines().collect();
    let gone: Vec<&&str> = full.iter().filter(|l| !waived.contains(l)).collect();
    assert!(
        waived.iter().all(|l| full.contains(l)),
        "the waiver added a rule"
    );
    assert_eq!(gone.len(), 2, "{gone:?}");
    assert!(
        gone.iter().all(|l| l.starts_with("(deny file-write* (")),
        "{gone:?}"
    );
    assert!(gone.iter().any(|l| l.contains(r#"[hH][uU][sS][kK][yY]"#)));
    assert!(gone.iter().any(|l| l.contains(r#"(\\.[gG][iI][tT]|"#)));
}

/// The list-version-2 table of the hard-deny page names every entry the
/// compiled lists add to version 1, and nothing else.
#[test]
fn the_documented_list_version_2_is_the_compiled_one() {
    // Read from the repository (the page is not part of the crate).
    let page = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../site/content/docs/hard-deny.md"),
    )
    .expect("the hard-deny page of the repository");
    let table = page
        .split("### Trust-handoff list version 2")
        .nth(1)
        .expect("the list-version-2 section");
    let mut anywhere = std::collections::BTreeSet::new();
    let mut home = std::collections::BTreeSet::new();
    for row in table
        .lines()
        .take_while(|l| !l.starts_with("Not on the list"))
    {
        let Some(first) = row.strip_prefix("| ").and_then(|r| r.split(" | ").next()) else {
            continue;
        };
        if first == "Entry" || first.starts_with("---") {
            continue;
        }
        let into = if first.starts_with("home ") {
            &mut home
        } else {
            &mut anywhere
        };
        into.extend(first.split('`').skip(1).step_by(2).map(str::to_string));
    }
    // Version 1 is the first 20 names (pinned above).
    for name in &presets::HANDOFF_ANYWHERE[20..] {
        assert!(anywhere.contains(*name), "{name} is not documented");
    }
    let known: Vec<&str> = presets::HANDOFF_ANYWHERE
        .iter()
        .chain(presets::HANDOFF_GIT_ENTRIES)
        .chain(presets::GIT_CONTROL_NAMES)
        .copied()
        .collect();
    for name in &anywhere {
        assert!(
            known.contains(&name.as_str()),
            "{name} is documented, not compiled"
        );
    }
    let compiled: std::collections::BTreeSet<String> = presets::HANDOFF_HOME[3..]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(home, compiled);
}

/// On tier T1 a writable workspace reaches `trust-handoff` names created
/// after spawn: the spawn-snapshot approximation is a gap until accepted by
/// name, and then it is recorded with the plan.
#[test]
fn the_t1_trust_handoff_approximation_is_accepted_only_by_name() {
    let w = AbsPath::new("/work").unwrap();
    let t1 = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 8,
    };
    let policy = agent_workspace::v3(&w);
    let Err(LowerError::Gaps(gaps)) = lower(&policy, t1, &LowerOptions::default()) else {
        panic!("expected gaps");
    };
    assert!(
        gaps.iter()
            .any(|g| g.construct == Construct::HdTrustHandoff && g.kind == GapKind::Approximation),
        "{gaps:?}"
    );
    let options = LowerOptions::default().accept_spawn_snapshot();
    let Ok(Plan::Linux(plan)) = lower(&policy, t1, &options) else {
        panic!("a Linux plan");
    };
    assert!(
        plan.degradations
            .iter()
            .any(|d| d.construct == Construct::HdTrustHandoff),
        "{:?}",
        plan.degradations
    );
}
