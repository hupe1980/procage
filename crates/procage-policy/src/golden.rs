//! The text of every public error, pinned in `tests/golden/errors.txt`.
//! `PROCAGE_BLESS=1 cargo test -p procage-policy --features serde --lib
//! golden` (or `just bless`) rewrites it; review the diff.

extern crate std;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::fmt::Display;

use crate::elf::ElfError;
use crate::explain::ExplainError;
use crate::format::UnsupportedVersion;
use crate::lower::{Tier, UnknownConstruct};
use crate::name::NameKind;
use crate::net::HostError;
use crate::policy::UnknownClass;
use crate::seatbelt::UnknownOperation;
use crate::{
    AbsPath, AllowlistError, CapabilityGap, Construct, EscapeError, GapKind, GlobError, GrantName,
    LowerError, NameError, PathError, PolicyError, Target, TargetError,
};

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
    fn add(&mut self, ty: &str, variant: &str, e: &dyn Display) {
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
        field(&mut self.text, "plain", &plain);
        if alt != plain {
            field(&mut self.text, "alt", &alt);
        }
    }

    fn all<E: Display>(&mut self, ty: &str, samples: Vec<(&'static str, E)>) {
        for (variant, e) in samples {
            self.add(ty, variant, &e);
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

fn abs(p: &str) -> AbsPath {
    AbsPath::new(p).unwrap()
}

fn linux(tier: Tier) -> Target {
    Target::Linux {
        tier,
        landlock_abi: 6,
    }
}

fn gap(construct: Construct, target: Target, kind: GapKind) -> CapabilityGap {
    CapabilityGap::new(construct, target, kind, None)
}

/// One sample per display branch of a gap.
fn gaps() -> Vec<CapabilityGap> {
    use Construct::*;
    let approx = GapKind::Approximation;
    let unsupported = GapKind::Unsupported;
    let mut subject = gap(FsProtect, Target::MacOs, unsupported.clone());
    subject.subject = Some("/w/.git/hooks".to_string());
    vec![
        gap(GrantTmpdir, linux(Tier::T1), approx.clone()),
        gap(HdSecrets, linux(Tier::T1), approx.clone()),
        gap(ExecProgram, linux(Tier::T1), approx.clone()),
        gap(ExecNever, linux(Tier::T2), approx.clone()),
        gap(NetProxy, linux(Tier::T2), approx),
        gap(ExecNever, Target::MacOs, unsupported.clone()),
        gap(HdSecrets, linux(Tier::T2), unsupported.clone()),
        gap(NetProxy, linux(Tier::T2), unsupported),
        subject,
        gap(
            FsProtect,
            Target::MacOs,
            GapKind::Unrepresentable(EscapeError::ControlCharacter { at: 3, byte: 0x0a }),
        ),
    ]
}

fn kind(gap: &CapabilityGap) -> &'static str {
    match gap.kind {
        GapKind::Approximation => "Approximation",
        GapKind::Unsupported => "Unsupported",
        GapKind::Unrepresentable(_) => "Unrepresentable",
    }
}

fn name_kind(kind: NameKind) -> (&'static str, &'static str) {
    match kind {
        NameKind::Grant => ("Grant", "Out"),
        NameKind::Tag => ("Tag", "a b"),
        NameKind::Name => ("Name", ""),
        NameKind::Operation => ("Operation", "default"),
        NameKind::Syscall => ("Syscall", "Open"),
        NameKind::Port => ("Port", "0"),
    }
}

#[test]
fn golden() {
    let mut g = Golden::default();
    let grant = || GrantName::new("out").unwrap();
    g.all(
        "PolicyError",
        variants!(PolicyError;
            ExecConflict => [PolicyError::ExecConflict],
            Workdir => [PolicyError::Workdir { path: abs("/w") }],
            EmptyPorts => [PolicyError::EmptyPorts],
            GrantAccess => [PolicyError::GrantAccess { name: grant() }],
            DuplicateGrant => [PolicyError::DuplicateGrant { name: grant() }],
            EmptyOperations => [PolicyError::EmptyOperations { index: 3 }],
            LandlockExtraAccess => [PolicyError::LandlockExtraAccess { path: abs("/srv") }],
        ),
    );
    g.all(
        "PathError",
        variants!(PathError;
            Empty => [PathError::Empty],
            Relative => [PathError::Relative],
            Nul => [PathError::Nul { at: 2 }],
            EmptyComponent => [PathError::EmptyComponent { at: 2 }],
            DotComponent => [PathError::DotComponent { at: 2 }],
            DotDotComponent => [PathError::DotDotComponent { at: 2 }],
            TrailingSlash => [PathError::TrailingSlash],
        ),
    );
    g.all(
        "GlobError",
        variants!(GlobError;
            Empty => [GlobError::Empty],
            Relative => [GlobError::Relative],
            ControlCharacter => [GlobError::ControlCharacter { at: 4 }],
            UnsupportedSyntax => [GlobError::UnsupportedSyntax { at: 4, ch: '[' }],
            MisplacedDoubleStar => [GlobError::MisplacedDoubleStar { at: 4 }],
            TrailingEscape => [GlobError::TrailingEscape],
        ),
    );
    g.all(
        "EscapeError",
        variants!(EscapeError;
            NotUtf8 => [EscapeError::NotUtf8 { at: 5 }],
            ControlCharacter => [EscapeError::ControlCharacter { at: 5, byte: 0x1b }],
        ),
    );
    g.all(
        "ElfError",
        variants!(ElfError;
            Truncated => [ElfError::Truncated],
            BadProgramHeaders => [ElfError::BadProgramHeaders],
            BadInterpreter => [ElfError::BadInterpreter],
        ),
    );
    g.all(
        "HostError",
        variants!(HostError;
            Empty => [HostError::Empty],
            TooLong => [HostError::TooLong],
            Byte => [HostError::Byte("\\u{0}".to_string())],
            NonAscii => [HostError::NonAscii],
            Label => [HostError::Label],
            Number => [HostError::Number],
        ),
    );
    g.all(
        "AllowlistError",
        variants!(AllowlistError;
            Empty => [AllowlistError::Empty],
            TooWide => [AllowlistError::TooWide("*.com".to_string())],
            Invalid => [AllowlistError::Invalid {
                entry: "a..b".to_string(),
                reason: HostError::Label.to_string(),
            }],
        ),
    );
    for kind in [
        NameKind::Grant,
        NameKind::Tag,
        NameKind::Name,
        NameKind::Operation,
        NameKind::Syscall,
        NameKind::Port,
    ] {
        let (variant, value) = name_kind(kind);
        let e = NameError {
            kind,
            value: value.to_string(),
        };
        g.add("NameError", variant, &e);
    }
    g.all(
        "ExplainError",
        variants!(ExplainError;
            NotCanonical => [
                ExplainError::NotCanonical { canonical: Some(abs("/private/tmp")) },
                ExplainError::NotCanonical { canonical: None },
            ],
        ),
    );
    g.all(
        "TargetError",
        variants!(TargetError;
            LandlockTooOld => [TargetError::LandlockTooOld { tier: Tier::T1, abi: 1, min: 2 }],
        ),
    );
    for gap in gaps() {
        g.add("CapabilityGap", kind(&gap), &gap);
    }
    g.all(
        "LowerError",
        variants!(LowerError;
            Invalid => [LowerError::Invalid(vec![PolicyError::ExecConflict, PolicyError::EmptyPorts])],
            Target => [LowerError::Target(TargetError::LandlockTooOld { tier: Tier::T2, abi: 0, min: 1 })],
            Gaps => [LowerError::Gaps(gaps()[..2].to_vec())],
            LimitExceeded => [LowerError::LimitExceeded { limit: 2000, rules: 2001 }],
        ),
    );
    g.add(
        "UnknownConstruct",
        "",
        &UnknownConstruct("fs-nope".to_string()),
    );
    g.add("UnknownClass", "", &UnknownClass("nope".to_string()));
    g.add(
        "UnknownOperation",
        "",
        &UnknownOperation("file-nope".to_string()),
    );
    g.add("UnsupportedVersion", "", &UnsupportedVersion(1));
    g.add("UnsupportedVersion", "", &UnsupportedVersion(3));
    compare(&g.text);
}
