//! The base: its allows are pinned (a new allow is a Security change), they
//! land in the allow block, they name a terminal only when asked, they grant
//! nothing personal, and its quiet denies hide no hard-deny target.

mod common;

use common::*;
use procage_policy::linux::RuleTarget;
use procage_policy::*;

const MACOS_ALLOWS: &[&str] = &[
    r#"(allow file-read* (literal "/"))"#,
    r#"(allow file-read* (require-any (literal "/dev/random") (literal "/dev/urandom")))"#,
    r#"(allow file-read* (require-any (subpath "/Library/Preferences/Logging") (subpath "/private/etc") (subpath "/private/var/db/timezone") (subpath "/private/var/select") (subpath "/usr/share") (subpath "/Library/Perl") (subpath "/Library/Ruby") (literal "/Library/Preferences/.GlobalPreferences.plist") (literal "/Library/Preferences/com.apple.dt.Xcode.plist") (literal "/dev/autofs_nowait") (literal "/private/var/db/xcode_select_link") (regex "^/Users/[^/]+/\\.CFUserTextEncoding$") (regex "^/(opt/homebrew|usr/local)/etc/(openssl@[0-9.]+/(openssl\\.cnf|cert\\.pem|certs(/.*)?)|ca-certificates/cert\\.pem)$")))"#,
    r#"(allow file-read* file-write-data (require-any (literal "/dev/dtracehelper") (literal "/dev/null") (literal "/dev/zero")))"#,
    r#"(allow file-read* file-write-data (subpath "/dev/fd"))"#,
    r#"(allow file-read* process-exec* file-map-executable (require-any (subpath "/System") (subpath "/bin") (subpath "/sbin") (subpath "/usr/bin") (subpath "/usr/lib") (subpath "/usr/libexec") (subpath "/usr/sbin") (subpath "/Library/Developer/CommandLineTools") (subpath "/opt/homebrew/Caskroom") (subpath "/opt/homebrew/Cellar") (subpath "/opt/homebrew/Frameworks") (subpath "/opt/homebrew/bin") (subpath "/opt/homebrew/include") (subpath "/opt/homebrew/lib") (subpath "/opt/homebrew/libexec") (subpath "/opt/homebrew/opt") (subpath "/opt/homebrew/sbin") (subpath "/opt/homebrew/share") (subpath "/usr/local/Cellar") (subpath "/usr/local/Frameworks") (subpath "/usr/local/bin") (subpath "/usr/local/include") (subpath "/usr/local/lib") (subpath "/usr/local/libexec") (subpath "/usr/local/opt") (subpath "/usr/local/sbin") (subpath "/usr/local/share") (regex "^/Applications/Xcode[^/]*\\.app/Contents/")))"#,
    r#"(allow file-read-metadata (require-any (literal "/Library") (literal "/etc") (literal "/private") (literal "/private/var") (literal "/tmp") (literal "/usr") (literal "/var") (literal "/Applications") (literal "/Library/Developer") (literal "/Users") (literal "/opt") (literal "/opt/homebrew") (literal "/opt/homebrew/etc") (literal "/private/var/db") (literal "/usr/local") (literal "/usr/local/etc") (regex "^/private/var/folders(/[^/]+){0,3}$") (regex "^/Users/[^/]+$") (regex "^/Applications/Xcode[^/]*\\.app(/Contents)?$")))"#,
    r#"(allow ipc-posix-shm-read* (ipc-posix-name "apple.shm.notification_center"))"#,
    r#"(allow mach-lookup (require-any (global-name "com.apple.SystemConfiguration.configd") (global-name "com.apple.TrustEvaluationAgent") (global-name "com.apple.oahd") (global-name "com.apple.system.notification_center") (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent")))"#,
    // From the process-access class, on every base.
    r#"(allow process-info-pidinfo (target same-sandbox))"#,
    r#"(allow sysctl-read)"#,
];

const MACOS_TTY: &str = r#"(allow file-read* file-write-data file-ioctl (require-any (literal "/dev/tty") (regex "^/dev/ttys[0-9]+$")))"#;

const LINUX_ABI6: &[(&str, &str, u64)] = &[
    ("path", "/dev/null", 0x6),
    ("path", "/dev/random", 0x4),
    ("path", "/dev/urandom", 0x4),
    ("path", "/dev/zero", 0x6),
    ("path", "/etc", 0xc),
    ("if-exists", "/bin", 0xd),
    ("if-exists", "/lib", 0xd),
    ("if-exists", "/lib32", 0xd),
    ("if-exists", "/lib64", 0xd),
    ("if-exists", "/sbin", 0xd),
    ("if-exists", "/usr", 0xd),
];

fn base(tty: Tty) -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.tty = tty;
    p
}

fn allows(p: &Policy) -> Vec<String> {
    seatbelt_plan(p, &LowerOptions::default())
        .profile
        .lines()
        .filter(|l| l.starts_with("(allow"))
        .map(String::from)
        .collect()
}

#[test]
fn macos_content_is_pinned() {
    assert_eq!(allows(&base(Tty::None)), MACOS_ALLOWS);
    let mut with_tty: Vec<&str> = MACOS_ALLOWS.to_vec();
    with_tty.insert(5, MACOS_TTY);
    assert_eq!(allows(&base(Tty::Inherit)), with_tty);
}

#[test]
fn linux_content_is_pinned() {
    let target = Target::Linux {
        tier: Tier::T2,
        landlock_abi: 6,
    };
    let Ok(Plan::Linux(plan)) = lower(&base(Tty::None), target, &LowerOptions::default()) else {
        panic!("no Linux plan");
    };
    let got: Vec<(&str, String, u64)> = plan
        .landlock
        .rules
        .iter()
        .map(|r| match &r.target {
            RuleTarget::Path(p) => ("path", p.to_string(), r.access.0),
            RuleTarget::PathIfExists(p) => ("if-exists", p.to_string(), r.access.0),
            other => panic!("unexpected base target {other:?}"),
        })
        .collect();
    let want: Vec<(&str, String, u64)> = LINUX_ABI6
        .iter()
        .map(|(k, p, a)| (*k, p.to_string(), *a))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn base_allows_come_before_every_deny() {
    let mut p = base(Tty::Inherit);
    p.fs.push(subpath(Access::Write, "/work"));
    p.fs.push(subpath(Access::Protect, "/work/.git"));
    let profile = seatbelt_plan(&p, &LowerOptions::default()).profile;
    let lines: Vec<&str> = profile.lines().skip(2).collect();
    let last_allow = lines.iter().rposition(|l| l.starts_with("(allow")).unwrap();
    // Early unreported denies come first on purpose: every allow after them
    // still wins.
    let first_deny = lines
        .iter()
        .position(|l| l.starts_with("(deny") && !l.contains("(with no-report)"))
        .unwrap();
    assert!(last_allow < first_deny, "{profile}");
    let tty = lines.iter().position(|l| *l == MACOS_TTY).unwrap();
    let tiocsti = lines
        .iter()
        .position(|l| *l == "(deny file-ioctl (ioctl-command #x80017472))")
        .unwrap();
    assert!(tty < tiocsti);
}

/// No terminal without one; the caller's terminals with `Tty::Inherit`;
/// with `Tty::NewPty` only `/dev/tty` and the run's own device (an
/// extension class on macOS, a per-spawn rule on Linux), under any base.
#[test]
fn terminals_by_tty_mode() {
    let terminal_lines = |p: &Policy| -> Vec<String> {
        allows(p)
            .into_iter()
            .filter(|l| l.contains("/dev/tty") || l.contains(PTY_EXTENSION_CLASS))
            .collect()
    };
    assert!(terminal_lines(&base(Tty::None)).is_empty());
    let mut bare = Policy::default();
    bare.tty = Tty::NewPty;
    for p in [base(Tty::NewPty), bare.clone()] {
        let lines = terminal_lines(&p);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!("(extension \"{PTY_EXTENSION_CLASS}\")")));
        assert!(lines[0].contains("(literal \"/dev/tty\")"));
        assert!(!lines[0].contains("ttys"), "{lines:?}");
    }
    let target = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 8,
    };
    let tty_rules = |p: &Policy| match lower(p, target, &LowerOptions::default()) {
        Ok(Plan::Linux(plan)) => plan
            .landlock
            .rules
            .iter()
            .map(|r| format!("{:?}", r.target))
            .filter(|t| t.contains("/dev/pts") || t.contains("/dev/tty"))
            .collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert!(tty_rules(&base(Tty::None)).is_empty());
    assert_eq!(tty_rules(&base(Tty::Inherit)).len(), 2);
    for p in [base(Tty::NewPty), bare] {
        let rules = tty_rules(&p);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert!(rules[0].contains("/dev/tty"), "{rules:?}");
    }
}

#[test]
fn base_services_are_not_hard_denied_services() {
    let hard: Vec<String> = seatbelt_plan(&Policy::default(), &LowerOptions::default())
        .profile
        .lines()
        .filter(|l| l.starts_with("(deny mach-lookup"))
        .map(String::from)
        .collect();
    for service in procage_policy::base::MACOS_SERVICES {
        for line in &hard {
            assert!(!line.contains(service), "{service} is hard-denied: {line}");
        }
        for prefix in [
            "com.apple.lsd.",
            "com.apple.coreservices.",
            "com.apple.pasteboard",
        ] {
            assert!(
                !service.starts_with(prefix),
                "{service} is a handoff service"
            );
        }
    }
}

/// The base reads no file under a home, a volume or a temporary directory:
/// it names `/Users` and the per-user folders only for metadata, and each
/// home only for CoreFoundation's text-encoding file.
#[test]
fn base_names_nothing_personal() {
    for p in [base(Tty::None), base(Tty::Inherit)] {
        for line in allows(&p) {
            for personal in [
                "subpath \"/Users",
                "subpath \"/private/var/folders",
                "/private/tmp",
                "/Volumes",
                "network",
            ] {
                assert!(!line.contains(personal), "{personal} in {line}");
            }
            if !line.starts_with("(allow file-read-metadata") {
                for (at, _) in line.match_indices("/Users") {
                    assert!(
                        line[at..].starts_with("/Users/[^/]+/\\\\.CFUserTextEncoding$"),
                        "{line}"
                    );
                }
                assert!(!line.contains("/private/var/folders"), "{line}");
            }
        }
    }
    // Without a base, only the process-access class's allow of the run's own
    // process information, which its early deny would otherwise take away.
    assert_eq!(
        allows(&Policy::default()),
        ["(allow process-info-pidinfo (target same-sandbox))"]
    );
}

/// An SBPL rule with no filter applies everywhere: no base rule may lack
/// one, except the unconditional `sysctl-read`.
#[test]
fn every_base_rule_has_a_filter() {
    for p in [base(Tty::None), base(Tty::Inherit)] {
        for line in allows(&p) {
            if line == "(allow sysctl-read)" {
                continue;
            }
            assert!(
                line.matches('(').count() > 1,
                "unfiltered base rule: {line}"
            );
        }
    }
    let rules = base::macos_allow(Tty::Inherit);
    assert!(
        rules
            .iter()
            .all(|r| !r.filters.is_empty() || r.ops == ["sysctl-read"])
    );
}

/// The base looks up neither `com.apple.bsd.dirhelper` nor
/// `com.apple.system.opendirectoryd.membership`: with either, tools would
/// use the user's shared temporary directory.
#[test]
fn base_allows_no_shared_temporary_directory_service() {
    for line in allows(&base(Tty::None)) {
        assert!(
            !line.contains("dirhelper") && !line.contains("membership"),
            "{line}"
        );
    }
}

/// The directories on the way to the policy's own paths can be examined
/// (not listed), so resolving a granted path works.
#[test]
fn base_allows_metadata_of_the_policys_ancestors() {
    let rule = r#"(allow file-read-metadata (require-any (literal "/Users") (literal "/Users/a") (literal "/Users/a/proj")))"#;
    let mut p = base(Tty::None);
    p.fs.push(FsRule::new(
        Access::Write,
        FsTarget::Subpath(AbsPath::new("/Users/a/proj/ws").unwrap()),
    ));
    assert!(allows(&p).iter().any(|l| l == rule), "{:#?}", allows(&p));
    p.base = Base::None;
    assert!(!allows(&p).iter().any(|l| l == rule));
    // A policy without paths below the root adds nothing.
    assert_eq!(allows(&base(Tty::None)).len(), MACOS_ALLOWS.len());
}

fn macos_profile(p: &Policy) -> String {
    match lower(p, Target::MacOs, &allow_all()) {
        Ok(Plan::Seatbelt(plan)) => plan.profile,
        other => panic!("{other:?}"),
    }
}

fn quiet_lines(profile: &str) -> Vec<&str> {
    // Without the process-access class's early deny, in every profile.
    profile
        .lines()
        .filter(|l| l.ends_with(" (with no-report))") && !l.contains("process-info-pidinfo"))
        .collect()
}

/// The quiet rules only deny, and come before every allow: removing them
/// gives the same allows, for every reference policy.
#[test]
fn quiet_rules_deny_only_and_precede_every_allow() {
    for (name, mut policy) in reference_policies() {
        policy.base = Base::System;
        let profile = macos_profile(&policy);
        let quiet = quiet_lines(&profile);
        assert!(!quiet.is_empty(), "{name}");
        assert!(quiet.iter().all(|l| l.starts_with("(deny ")), "{name}");
        let lines: Vec<&str> = profile.lines().collect();
        let last_quiet = lines.iter().rposition(|l| quiet.contains(l)).unwrap();
        let first_allow = lines.iter().position(|l| l.starts_with("(allow")).unwrap();
        assert!(last_quiet < first_allow, "{name}");
    }
}

/// No quiet target is the target of a hard-deny or data-class rule, a
/// home directory, `/Volumes` or a temporary directory, so silencing never
/// hides an attempt on them; `system-info` is quiet for one information
/// type only.
#[test]
fn quiet_targets_are_not_hard_deny_targets() {
    let hard: Vec<String> = macos_profile(&hard_deny_base())
        .lines()
        .filter(|l| l.starts_with("(deny") && !l.starts_with("(deny default"))
        .map(String::from)
        .collect();
    for service in base::MACOS_QUIET_SERVICES {
        assert!(hard.iter().all(|l| !l.contains(service)), "{service}");
        // The service-handoff class denies `com.apple.lsd.` by prefix.
        assert!(!service.starts_with("com.apple.lsd."), "{service}");
        assert!(!service.contains('*'), "{service}");
    }
    for path in ["/dev/dtracehelper", "/dev/tty"] {
        assert!(
            hard.iter().all(|l| !l.contains(&format!("\"{path}\""))),
            "{path}"
        );
    }
    for bundle in base::MACOS_QUIET_BUNDLES {
        assert!(hard.iter().all(|l| !l.contains(bundle)), "{bundle}");
        for root in [
            "/Users",
            "/Volumes",
            "/private/tmp",
            "/tmp",
            "/private/var/folders",
            "/var/folders",
        ] {
            assert!(!bundle.starts_with(root), "{bundle}");
        }
        assert!(bundle.ends_with(".framework"), "one bundle: {bundle}");
    }
    assert_eq!(base::MACOS_QUIET_INFO_TYPES, ["vfs.disk-space"]);
    for line in quiet_lines(&macos_profile(&base(Tty::None))) {
        assert!(line.contains(" ("), "unfiltered: {line}");
        assert!(!line.starts_with("(deny system-info (with"), "{line}");
    }
}

/// The base's rules as text, the input of its revision: empty without a
/// base, and changed by any rule, quiet or not.
#[test]
fn rules_text_covers_every_rule() {
    for system in [base::BaseSystem::MacOs, base::BaseSystem::Linux] {
        assert!(base::rules_text(Base::None, system).is_empty());
        assert!(!base::rules_text(Base::System, system).is_empty());
    }
    let mac = base::rules_text(Base::System, base::BaseSystem::MacOs);
    for needle in [
        "com.apple.TrustEvaluationAgent",
        "com.apple.logd",
        "vfs.disk-space",
        "/dev/ttys",
    ] {
        assert!(mac.contains(needle), "{needle}");
    }
    let linux = base::rules_text(Base::System, base::BaseSystem::Linux);
    assert!(
        linux.contains("/dev/pts") && linux.contains("/usr"),
        "{linux}"
    );
}

/// Under `Exec::Never` and `Exec::Program` the base reads and maps its code
/// but executes nothing; the spawn's program is the one exec allowance.
#[test]
fn program_only_settings_take_exec_from_the_base() {
    for exec in [Exec::Never, Exec::Program] {
        for b in [Base::System] {
            let mut p = Policy::default();
            p.base = b;
            p.process.exec = exec;
            let profile = macos_profile(&p);
            let exec_lines: Vec<&str> = profile
                .lines()
                .filter(|l| l.starts_with("(allow") && l.contains("process-exec"))
                .collect();
            assert_eq!(
                exec_lines,
                [format!(
                    "(allow file-read* process-exec* file-map-executable (extension \"{PROGRAM_EXTENSION_CLASS}\"))"
                )],
                "{exec:?} {b:?}"
            );
            assert!(
                profile.contains("(allow file-read* file-map-executable"),
                "{exec:?} {b:?}"
            );

            let target = Target::Linux {
                tier: Tier::T2,
                landlock_abi: 6,
            };
            let Ok(Plan::Linux(plan)) = lower(&p, target, &allow_all()) else {
                panic!("no Linux plan");
            };
            for rule in &plan.landlock.rules {
                let executes = rule.access.contains(linux::AccessFs::EXECUTE);
                assert_eq!(executes, rule.target == RuleTarget::Program, "{rule:?}");
            }
            let supervised: Vec<_> = plan
                .seccomp
                .iter()
                .filter(|r| r.action == linux::Action::Supervise)
                .map(|r| (r.syscall.as_str().to_string(), r.reason))
                .collect();
            if exec == Exec::Never {
                assert_eq!(
                    supervised,
                    [
                        ("execve".to_string(), Some(DenyReason::Exec)),
                        ("execveat".to_string(), Some(DenyReason::Exec))
                    ]
                );
            } else {
                assert!(supervised.is_empty());
            }
        }
    }
}

/// `Exec::Program` is exact on macOS and an approximation on Linux;
/// `Exec::Never` is exact in the lowering on both (the Linux backend raises
/// the gap where no supervisor can run).
#[test]
fn program_is_approximated_on_linux_only() {
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.exec = Exec::Program;
    assert!(lower(&p, Target::MacOs, &LowerOptions::default()).is_ok());
    let target = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 6,
    };
    let Err(LowerError::Gaps(gaps)) = lower(&p, target, &LowerOptions::default()) else {
        panic!("expected the exec-program gap");
    };
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        (gaps[0].construct, gaps[0].kind.clone()),
        (Construct::ExecProgram, GapKind::Approximation)
    );
    let Ok(Plan::Linux(plan)) = lower(
        &p,
        target,
        &LowerOptions::default().allow(Construct::ExecProgram),
    ) else {
        panic!("accepted, the plan lowers");
    };
    assert!(
        plan.degradations
            .iter()
            .any(|d| d.construct == Construct::ExecProgram)
    );
    p.process.exec = Exec::Never;
    assert!(lower(&p, target, &LowerOptions::default()).is_ok());
}

/// Every macOS program maps the system's code, which only a base allows
/// when no `Exec` rule may exist: without a base, the settings are refused
/// with a message that names the fix. Linux needs no base (Landlock does
/// not check mapping code).
#[test]
fn program_only_settings_need_a_base_on_macos() {
    for exec in [Exec::Never, Exec::Program] {
        let mut p = Policy::default();
        p.process.exec = exec;
        let Err(LowerError::Gaps(gaps)) = lower(&p, Target::MacOs, &allow_all()) else {
            panic!("{exec:?}: expected a gap");
        };
        assert_eq!(gaps[0].kind, GapKind::Unsupported);
        assert!(
            gaps[0].to_string().contains("use Base::System"),
            "{}",
            gaps[0]
        );
        let target = Target::Linux {
            tier: Tier::T2,
            landlock_abi: 6,
        };
        assert!(lower(&p, target, &allow_all()).is_ok(), "{exec:?}");
    }
}

#[test]
fn exec_gaps_name_the_call_that_accepts_them() {
    let mut p = Policy::default();
    p.process.exec = Exec::Program;
    let target = Target::Linux {
        tier: Tier::T1,
        landlock_abi: 6,
    };
    let Err(LowerError::Gaps(gaps)) = lower(&p, target, &LowerOptions::default()) else {
        panic!("expected a gap");
    };
    let message = gaps[0].to_string();
    for part in [
        "LowerOptions::allow(Construct::ExecProgram)",
        "allow=[\"exec-program\"]",
        "allow: [\"exec-program\"]",
    ] {
        assert!(message.contains(part), "{message}");
    }
}
