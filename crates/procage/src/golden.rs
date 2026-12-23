//! The text of every public error and hint, pinned in
//! `tests/golden/errors.txt`. `PROCAGE_BLESS=1 cargo test -p procage --lib
//! golden` (or `just bless`) rewrites it; review the diff.

use std::fmt::Display;
use std::io;

use procage_policy::explain::ExplainError;
use procage_policy::{
    CapabilityGap, Construct, GapKind, HardDenyClass, LowerError, PolicyError, Target, Tier,
};

use crate::error::LIFTS;
use crate::receipt::ReceiptError;
use crate::{CageError, GrantError, LinkFinding, SpawnError, Step, Unsupported};

/// Samples by variant. The name match is exhaustive, so a new variant
/// does not compile until it is listed here with at least one sample.
macro_rules! variants {
    ($ty:ident; $($v:ident => [$($s:expr),+ $(,)?]),+ $(,)?) => {{
        fn name(e: &$ty) -> &'static str {
            match e {
                $($ty::$v { .. } => stringify!($v),)+
            }
        }
        let mut out: Vec<(&'static str, $ty)> = Vec::new();
        $($(
            let sample: $ty = $s;
            assert_eq!(name(&sample), stringify!($v), "a sample under the wrong variant");
            out.push((stringify!($v), sample));
        )+)+
        out
    }};
}

#[derive(Default)]
struct Golden {
    text: String,
    seen: Vec<String>,
}

impl Golden {
    fn add(&mut self, ty: &str, variant: &str, e: &dyn Display, hint: Option<String>) {
        let head = match variant {
            "" => ty.to_string(),
            v => format!("{ty}::{v}"),
        };
        let n = self.seen.iter().filter(|s| **s == head).count();
        self.seen.push(head.clone());
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(&head);
        if n > 0 {
            self.text.push_str(&format!(" #{}", n + 1));
        }
        self.text.push('\n');
        let plain = format!("{e}");
        let alt = format!("{e:#}");
        // Cage and spawn errors print their hint with `{:#}`; the errors
        // they wrap only return it.
        let shown = ty == "CageError" || ty == "SpawnError";
        check(&plain, &alt, hint.as_deref(), shown);
        let alt = match &hint {
            Some(hint) if shown => alt.strip_suffix(&format!("\nhint: {hint}")).unwrap(),
            _ => &alt,
        };
        field(&mut self.text, "plain", &plain);
        if alt != plain {
            field(&mut self.text, "alt", alt);
        }
        if let Some(hint) = &hint {
            field(&mut self.text, "hint", hint);
        }
    }

    fn all<E: Display>(
        &mut self,
        ty: &str,
        samples: Vec<(&'static str, E)>,
        hint: impl Fn(&E) -> Option<String>,
    ) {
        for (variant, e) in samples {
            self.add(ty, variant, &e, hint(&e));
        }
    }
}

/// `  label: text`, continuation lines indented to the text.
fn field(out: &mut String, label: &str, text: &str) {
    let indent = " ".repeat(label.len() + 4);
    out.push_str(&format!("  {label}: "));
    out.push_str(&text.replace('\n', &format!("\n{indent}")));
    out.push('\n');
}

fn compare(text: &str) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/errors.txt");
    if std::env::var_os("PROCAGE_BLESS").is_some() {
        std::fs::write(path, text).unwrap();
        return;
    }
    let golden = std::fs::read_to_string(path).unwrap_or_default();
    if golden == text {
        return;
    }
    let (g, t): (Vec<&str>, Vec<&str>) = (golden.lines().collect(), text.lines().collect());
    let at = g.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let window = |lines: &[&str]| lines[at.saturating_sub(2)..(at + 3).min(lines.len())].join("\n");
    panic!(
        "error text differs from {path} at line {}:\n--- pinned\n{}\n+++ now\n{}\n\
         review the change; PROCAGE_BLESS=1 (`just bless`) rewrites the file",
        at + 1,
        window(&g),
        window(&t)
    );
}

/// `{}` is one line; `{:#}` adds the hint on a line of its own; a hint
/// that lifts a protection says so, after a narrower remedy.
fn check(plain: &str, alternate: &str, hint: Option<&str>, shown: bool) {
    assert!(!plain.contains('\n'), "{plain}");
    assert!(!plain.contains("hint:"), "{plain}");
    match hint {
        Some(hint) => {
            assert!(
                !shown || alternate.ends_with(&format!("\nhint: {hint}")),
                "{alternate}"
            );
            let lifting = [
                "waive",
                "Cage::fit",
                "allow_degrade",
                "accept_spawn_snapshot",
                ".allow(",
                "LinkAudit::Report",
            ];
            if lifting.iter().any(|w| hint.contains(w)) {
                let at = hint
                    .find(LIFTS)
                    .unwrap_or_else(|| panic!("unmarked: {hint}"));
                let first = lifting.iter().filter_map(|w| hint.find(w)).min().unwrap();
                assert!(first > 0 && at > first, "{hint}");
                assert!(
                    hint[..first].contains(' '),
                    "a narrower remedy first: {hint}"
                );
            }
        }
        None => assert!(!alternate.contains("hint:"), "{alternate}"),
    }
}

fn gap(construct: Construct) -> CapabilityGap {
    CapabilityGap::new(
        construct,
        Target::Linux {
            tier: Tier::T2,
            landlock_abi: 4,
        },
        GapKind::Unsupported,
        None,
    )
}

fn approx(construct: Construct) -> CapabilityGap {
    let mut gap = gap(construct);
    gap.kind = GapKind::Approximation;
    gap
}

fn io() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOENT)
}

fn steps() -> Vec<(&'static str, Step)> {
    variants!(Step;
        Session => [Step::Session],
        Lifetime => [Step::Lifetime],
        Namespaces => [Step::Namespaces],
        IdMap => [Step::IdMap],
        Mounts => [Step::Mounts],
        Capabilities => [Step::Capabilities],
        Rlimit => [Step::Rlimit],
        Fds => [Step::Fds],
        NoNewPrivs => [Step::NoNewPrivs],
        Landlock => [Step::Landlock],
        Seccomp => [Step::Seccomp],
        Apply => [Step::Apply],
        Verify => [Step::Verify],
        Consume => [Step::Consume],
        Listener => [Step::Listener],
        Cgroup => [Step::Cgroup],
    )
}

fn unsupported() -> Vec<(&'static str, Unsupported)> {
    let build = || "25G342".to_string();
    variants!(Unsupported;
        Symbol => [Unsupported::Symbol { symbol: "sandbox_compile_string", os_build: build() }],
        ApplyMethod => [Unsupported::ApplyMethod { os_build: build(), detail: "the profile was applied but /private/var/empty could be opened".into() }],
        RunMarker => [Unsupported::RunMarker { os_build: build(), detail: "no marker".into() }],
        Landlock => [
            Unsupported::Landlock { abi: 0, needed: 1 },
            Unsupported::Landlock { abi: 2, needed: 3 },
        ],
        Tier => [
            Unsupported::Tier { requested: Tier::T1, userns_errno: Some(libc::EPERM) },
            Unsupported::Tier { requested: Tier::T2, userns_errno: None },
        ],
        Syscall => [Unsupported::Syscall { name: "open".into() }],
        ExecThreads => [Unsupported::ExecThreads { threads: 4 }],
        Setting => [Unsupported::Setting { setting: "Signals::Any" }],
        EnvClear => [Unsupported::EnvClear],
    )
}

fn grants() -> Vec<(&'static str, GrantError)> {
    variants!(GrantError;
        Undeclared => [GrantError::Undeclared { name: "x".into() }],
        Missing => [GrantError::Missing { name: "out".into(), path: "/w/out".into(), error: io() }],
        Reserved => [GrantError::Reserved { name: "tmpdir".into() }],
        TmpdirWithExec => [GrantError::TmpdirWithExec],
        Issue => [GrantError::Issue { name: "out".into(), path: "/w/out".into() }],
        CaseSensitive => [GrantError::CaseSensitive { name: "out".into(), path: "/Vol/out".into() }],
        Covers => [GrantError::Covers { name: "out".into(), hidden: "/w/out/.env".into() }],
        CoversClass => [GrantError::CoversClass { name: "out".into(), class: HardDenyClass::Secrets }],
    )
}

fn cages() -> Vec<(&'static str, CageError)> {
    variants!(CageError;
        AlreadySandboxed => [CageError::AlreadySandboxed],
        Unsupported => [CageError::Unsupported(Unsupported::EnvClear)],
        Lower => [
            CageError::Lower(LowerError::Gaps(vec![
                gap(Construct::FsProtect),
                gap(Construct::NetProxy),
                gap(Construct::SignalsSelfAndChildren),
            ])),
            CageError::Lower(LowerError::Gaps(vec![
                approx(Construct::HdTrustHandoff),
                approx(Construct::GrantTmpdir),
            ])),
            CageError::Lower(LowerError::Gaps(vec![
                approx(Construct::ExecProgram),
                approx(Construct::GrantTmpdir),
            ])),
            CageError::Lower(LowerError::Invalid(vec![PolicyError::ExecConflict])),
            CageError::Lower(LowerError::LimitExceeded { limit: 2000, rules: 2001 }),
        ],
        Path => [CageError::Path { path: "/nope".into(), error: io() }],
        CaseSensitive => [CageError::CaseSensitive { path: "/Vol/x".into() }],
        Compile => [CageError::Compile { message: "bad".into() }],
        LimitExceeded => [CageError::LimitExceeded { limit: 2000, rules: 2001 }],
        ProfileCache => [CageError::ProfileCache {
            path: "/c".into(),
            reason: "belongs to another user".into(),
        }],
        Grant => [CageError::Grant(GrantError::Undeclared { name: "x".into() })],
        Explain => [CageError::Explain(ExplainError::NotCanonical { canonical: None })],
        ProxyFeature => [CageError::ProxyFeature],
        Io => [CageError::Io(io())],
    )
}

fn spawns() -> Vec<(&'static str, SpawnError)> {
    let link = |symbolic| LinkFinding {
        path: "/w/.env".into(),
        links: 2,
        symbolic,
    };
    variants!(SpawnError;
        AlreadySandboxed => [SpawnError::AlreadySandboxed],
        Unsupported => [SpawnError::Unsupported(Unsupported::Tier {
            requested: Tier::T1,
            userns_errno: Some(libc::EPERM),
        })],
        Path => [SpawnError::Path { path: "/p".into(), error: io() }],
        Compile => [SpawnError::Compile { message: "bad".into() }],
        Grant => [SpawnError::Grant(GrantError::CoversClass {
            name: "out".into(),
            class: HardDenyClass::Secrets,
        })],
        Fd => [SpawnError::Fd { fd: 9 }],
        Tmpdir => [SpawnError::Tmpdir(io())],
        Workdir => [SpawnError::Workdir { path: "/w".into(), error: io() }],
        Walk => [SpawnError::Walk { root: "/w".into(), limit: 10 }],
        MountMoved => [
            SpawnError::MountMoved { path: "/m".into(), link: Some("/l".into()) },
            SpawnError::MountMoved { path: "/m".into(), link: None },
        ],
        Gaps => [SpawnError::Gaps(vec![gap(Construct::IpcUnixSockets)])],
        Apply => [SpawnError::Apply { step: Step::Landlock, errno: libc::EPERM }],
        Io => [SpawnError::Io(io())],
        Script => [SpawnError::Script { program: "/w/run.sh".into() }],
        ProgramLink => [SpawnError::ProgramLink {
            link: "/opt/homebrew/bin/jq".into(),
            program: "/opt/homebrew/Cellar/jq/1.8.1/bin/jq".into(),
        }],
        Interpreter => [SpawnError::Interpreter {
            program: "/w/a.out".into(),
            reason: "not absolute".into(),
        }],
        HardLinks => [SpawnError::HardLinks(vec![link(false), link(true)])],
        GroupLeader => [SpawnError::GroupLeader],
        NoRuntime => [SpawnError::NoRuntime],
    )
}

#[test]
fn golden() {
    let mut g = Golden::default();
    g.all("Step", steps(), |_| None);
    g.all("Unsupported", unsupported(), Unsupported::hint);
    g.all("GrantError", grants(), GrantError::hint);
    g.all("CageError", cages(), CageError::hint);
    g.all("SpawnError", spawns(), SpawnError::hint);
    g.all(
        "ReceiptError",
        variants!(ReceiptError;
            UnsupportedVersion => [ReceiptError::UnsupportedVersion(2)],
            Invalid => [ReceiptError::Invalid("unknown field `extra`".into())],
        ),
        |_| None,
    );
    compare(&g.text);
}

/// The errors that come with a remedy keep it.
#[test]
fn hints_where_there_is_a_remedy() {
    for (variant, e) in cages() {
        let needs = [
            "AlreadySandboxed",
            "Lower",
            "Compile",
            "LimitExceeded",
            "ProxyFeature",
        ];
        if needs.contains(&variant) {
            assert!(e.hint().is_some(), "{e}");
        }
    }
    let (_, grant) = &spawns()[4];
    assert!(grant.hint().unwrap().contains(LIFTS));
}

/// Gaps that one option accepts get a hint naming that option in full.
#[test]
fn approximation_gaps_name_the_exact_option() {
    let hint = |gaps| CageError::Lower(LowerError::Gaps(gaps)).hint().unwrap();
    let snapshot = hint(vec![
        approx(Construct::HdTrustHandoff),
        approx(Construct::GrantTmpdir),
    ]);
    assert!(
        snapshot.contains("LowerOptions::default().accept_spawn_snapshot()"),
        "{snapshot}"
    );
    let named = hint(vec![
        approx(Construct::ExecProgram),
        approx(Construct::GrantTmpdir),
    ]);
    assert!(
        named.contains(".allow(Construct::ExecProgram).allow(Construct::GrantTmpdir)"),
        "{named}"
    );
    let mixed = hint(vec![
        approx(Construct::GrantTmpdir),
        gap(Construct::HdTrustHandoff),
    ]);
    assert!(mixed.contains("Cage::fit"), "{mixed}");
}
