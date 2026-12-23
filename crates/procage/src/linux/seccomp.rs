//! The seccomp filter, built in the parent from the plan's denies for the
//! native architecture.
//!
//! The program checks the architecture first and kills the process on any
//! other (32-bit compat calls), and on x86_64 also kills x32 calls. Then it
//! has one block per deny: load the syscall number, compare, test the
//! condition on an argument, return the deny's errno. Blocks are independent,
//! so every jump stays short. Everything else is allowed.

use procage_policy::linux::{
    AF_INET, AF_INET6, AF_UNIX, Action, CLONE_NEW_ANY, CLONE_THREAD, Condition, F_SETOWN,
    IPPROTO_TCP, NEWEST_SYSCALL, O_ACCMODE, O_TRUNC, SIGN_BIT, SOCK_STREAM, SOCK_TYPE_MASK,
    SeccompRule, Syscall, SyscallArch,
};

/// One classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Insn {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

const LD_W_ABS: u16 = 0x20;
const JMP_JA: u16 = 0x05;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const ALU_AND_K: u16 = 0x54;
const RET_K: u16 = 0x06;

pub(crate) const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub(crate) const RET_ERRNO: u32 = 0x0005_0000;
pub(crate) const RET_ALLOW: u32 = 0x7fff_0000;

/// Offsets in `struct seccomp_data`.
const NR: u32 = 0;
const ARCH: u32 = 4;
/// The low 32 bits of argument `n` (little-endian).
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

/// `__X32_SYSCALL_BIT`.
const X32_BIT: u32 = 0x4000_0000;

/// An architecture: its audit value, whether x32 calls must be killed, and
/// its syscall numbers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Arch {
    pub(crate) audit: u32,
    pub(crate) kill_x32: bool,
    /// Its syscall numbers.
    pub(crate) syscalls: SyscallArch,
}

/// The architecture procage was built for.
#[cfg(target_arch = "x86_64")]
pub(crate) const NATIVE: Arch = Arch {
    audit: 0xc000_003e,
    kill_x32: true,
    syscalls: SyscallArch::X86_64,
};

/// The architecture procage was built for.
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE: Arch = Arch {
    audit: 0xc000_00b7,
    kill_x32: false,
    syscalls: SyscallArch::Aarch64,
};

impl Arch {
    /// The syscall's number here; `Ok(None)`: it does not exist on this
    /// architecture; `Err`: the table does not know the name.
    pub(crate) fn number(&self, call: &Syscall) -> Result<Option<u32>, ()> {
        if Syscall::from_name(call.as_str()).is_err() {
            return Err(());
        }
        Ok(call.number(self.syscalls))
    }
}

const fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

const fn ld(offset: u32) -> Insn {
    insn(LD_W_ABS, 0, 0, offset)
}

const fn ret(k: u32) -> Insn {
    insn(RET_K, 0, 0, k)
}

/// The return value of a deny; with `notify`, an `EPERM` deny goes to the
/// supervisor, which answers `EPERM` and records it. A `Supervise` rule
/// always goes to the supervisor.
fn verdict(action: Action, notify: bool) -> u32 {
    let errno = match action {
        Action::Supervise => return libc::SECCOMP_RET_USER_NOTIF,
        Action::Eperm if notify => return libc::SECCOMP_RET_USER_NOTIF,
        Action::Eperm => libc::EPERM,
        Action::Enosys => libc::ENOSYS,
        // An action this version does not know denies.
        _ => libc::EPERM,
    };
    RET_ERRNO | (errno as u32 & 0xffff)
}

/// A jump offset; blocks are built from short lists, so it always fits.
fn offset(n: usize) -> Result<u8, String> {
    u8::try_from(n).map_err(|_| "a seccomp rule with too many values".to_string())
}

/// The block after `ld nr; jeq nr`: the condition and the deny.
fn body(condition: &Condition, deny: Insn) -> Result<Vec<Insn>, String> {
    let any_of = |n: u32, values: &[u32]| -> Result<Vec<Insn>, String> {
        // `ld arg; jeq v -> deny ...; ja over the deny; deny`
        let mut out = vec![ld(arg(n))];
        for (i, &v) in values.iter().enumerate() {
            out.push(insn(JEQ_K, offset(values.len() - i)?, 0, v));
        }
        out.push(insn(JMP_JA, 0, 0, 1));
        out.push(deny);
        Ok(out)
    };
    Ok(match condition {
        Condition::Always => vec![deny],
        Condition::SocketFamily(families) => any_of(0, families)?,
        Condition::SocketFamilyExcept(families) => {
            // `ld arg; jeq v -> past the deny ...; deny`
            let mut out = vec![ld(arg(0))];
            for (i, &v) in families.iter().enumerate() {
                out.push(insn(JEQ_K, offset(families.len() - i)?, 0, v));
            }
            out.push(deny);
            out
        }
        Condition::IoctlCommand(commands) => {
            // The kernel takes the command as 32 bits, so the high half is
            // ignored here too.
            let low: Vec<u32> = commands.iter().map(|&c| c as u32).collect();
            any_of(1, &low)?
        }
        Condition::CloneWithoutThread => vec![ld(arg(0)), insn(JSET_K, 1, 0, CLONE_THREAD), deny],
        Condition::CloneNewNamespace => vec![ld(arg(0)), insn(JSET_K, 0, 1, CLONE_NEW_ANY), deny],
        Condition::SocketNotTcp { unix } => {
            // ld family; jeq AF_UNIX -> unix ? allow : deny;
            // jeq AF_INET -> type; jeq AF_INET6 -> type; deny;
            // type: ld type; and mask; jeq SOCK_STREAM -> proto; deny;
            // proto: ld protocol; jeq 0 -> allow; jeq TCP -> allow; deny;
            // allow: (past the block).
            vec![
                ld(arg(0)),
                insn(JEQ_K, if *unix { 11 } else { 2 }, 0, AF_UNIX),
                insn(JEQ_K, 2, 0, AF_INET),
                insn(JEQ_K, 1, 0, AF_INET6),
                deny,
                ld(arg(1)),
                insn(ALU_AND_K, 0, 0, SOCK_TYPE_MASK),
                insn(JEQ_K, 1, 0, SOCK_STREAM),
                deny,
                ld(arg(2)),
                insn(JEQ_K, 2, 0, 0),
                insn(JEQ_K, 1, 0, IPPROTO_TCP),
                deny,
            ]
        }
        Condition::FlagsAny { arg: n, mask } if *n < 6 => {
            vec![ld(arg(u32::from(*n))), insn(JSET_K, 0, 1, *mask), deny]
        }
        Condition::ArgIn { arg: n, values } if *n < 6 => any_of(u32::from(*n), values)?,
        Condition::FileOwnerGroup => vec![
            // `ld command; jeq F_SETOWN -> next, else past the block; ld
            // owner; jset the sign -> deny, else past it`
            ld(arg(1)),
            insn(JEQ_K, 0, 3, F_SETOWN),
            ld(arg(2)),
            insn(JSET_K, 0, 1, SIGN_BIT),
            deny,
        ],
        Condition::TruncWithoutWrite { flags_arg } => {
            // `ld flags; and O_TRUNC|O_ACCMODE; jeq O_TRUNC (read-only) or
            // O_TRUNC|3 (no access) -> deny`
            vec![
                ld(arg(u32::from(*flags_arg))),
                insn(ALU_AND_K, 0, 0, O_TRUNC | O_ACCMODE),
                insn(JEQ_K, 2, 0, O_TRUNC),
                insn(JEQ_K, 1, 0, O_TRUNC | O_ACCMODE),
                insn(JMP_JA, 0, 0, 1),
                deny,
            ]
        }
        _ => return Err("a seccomp condition this version does not know".into()),
    })
}

/// The calls procage's child makes after installing the filter (handing
/// over the listener, checking the result) and std's exec, its failure
/// report and exit: every allowlist has them.
pub(crate) const START_CALLS: &[&str] = &[
    "close",
    "execve",
    "exit",
    "exit_group",
    "pipe2",
    "prctl",
    "recvfrom",
    "rt_sigreturn",
    "sendmsg",
    "write",
];

/// The calls a process that restricts itself keeps whatever its set says:
/// leaving and returning from a signal handler.
pub(crate) const EXIT_CALLS: &[&str] = &["exit", "exit_group", "rt_sigreturn"];

/// The numbers of `calls` and `extra` on `arch`, sorted, without repeats
/// (calls the architecture lacks are left out). Fails with the name of a
/// call the table does not know.
pub(crate) fn allowed_numbers(
    calls: &[Syscall],
    extra: &[&str],
    arch: &Arch,
) -> Result<Vec<u32>, String> {
    let start = extra
        .iter()
        .map(|n| Syscall::from_name(n).map_err(|_| (*n).to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut numbers = Vec::new();
    for call in calls.iter().chain(&start) {
        if let Some(nr) = arch.number(call).map_err(|()| call.to_string())? {
            numbers.push(nr);
        }
    }
    numbers.sort_unstable();
    numbers.dedup();
    Ok(numbers)
}

/// The architecture check: other architectures (32-bit compat calls) and,
/// on x86_64, x32 calls are killed.
fn prologue(arch: &Arch) -> Vec<Insn> {
    let mut prog = vec![
        ld(ARCH),
        insn(JEQ_K, 1, 0, arch.audit),
        ret(RET_KILL_PROCESS),
    ];
    if arch.kill_x32 {
        prog.extend([ld(NR), insn(JGE_K, 0, 1, X32_BIT), ret(RET_KILL_PROCESS)]);
    }
    prog
}

/// A balanced comparison tree over the syscall number in the accumulator:
/// returns `ALLOW` for every number in `sorted`, falls through for every
/// other. About two comparisons per level; long jumps use `JA`, so any
/// size fits.
fn allow_tree(sorted: &[u32]) -> Vec<Insn> {
    if sorted.len() <= 4 {
        return sorted
            .iter()
            .flat_map(|&nr| [insn(JEQ_K, 0, 1, nr), ret(RET_ALLOW)])
            .collect();
    }
    let (left, right) = sorted.split_at(sorted.len() / 2);
    let (left, right_code) = (allow_tree(left), allow_tree(right));
    let mut prog = Vec::with_capacity(left.len() + right_code.len() + 3);
    // At least right[0]: the next instruction jumps over the left half.
    prog.push(insn(JGE_K, 0, 1, right[0]));
    prog.push(insn(JMP_JA, 0, 0, left.len() as u32 + 1));
    prog.extend(left);
    // The left half fell through: skip the right one.
    prog.push(insn(JMP_JA, 0, 0, right_code.len() as u32));
    prog.extend(right_code);
    prog
}

/// The filter of `restrict_self`: `allowed` (sorted numbers) pass, every
/// other call returns `refusal`.
pub(crate) fn allowlist_only(allowed: &[u32], arch: &Arch, refusal: u32) -> Vec<Insn> {
    let mut prog = prologue(arch);
    prog.push(ld(NR));
    prog.extend(allow_tree(allowed));
    prog.push(ret(refusal));
    prog
}

/// `ENOSYS`, as a filter verdict.
pub(crate) const RET_ENOSYS: u32 = RET_ERRNO | libc::ENOSYS as u32;

/// The filter for `rules` on `arch`; with `notify`, `EPERM` denies are
/// reported to a supervisor (see [`verdict`]). With `allowed` (sorted
/// numbers, [`allowed_numbers`]) the calls the denies let through pass
/// only when listed; every other returns `ENOSYS`, or with `notify` goes
/// to the supervisor, which answers `ENOSYS`. Without, a call above the
/// newest known number returns `ENOSYS`. Fails with the name of a syscall
/// that has no number.
pub(crate) fn build(
    rules: &[SeccompRule],
    allowed: Option<&[u32]>,
    arch: &Arch,
    notify: bool,
) -> Result<Vec<Insn>, String> {
    let mut prog = prologue(arch);
    for rule in rules {
        let Some(nr) = arch
            .number(&rule.syscall)
            .map_err(|()| rule.syscall.to_string())?
        else {
            continue;
        };
        let body = body(&rule.condition, ret(verdict(rule.action, notify)))?;
        prog.push(ld(NR));
        prog.push(insn(JEQ_K, 0, offset(body.len())?, nr));
        prog.extend(body);
    }
    prog.push(ld(NR));
    match allowed {
        Some(allowed) => {
            prog.extend(allow_tree(allowed));
            prog.push(ret(if notify {
                libc::SECCOMP_RET_USER_NOTIF
            } else {
                RET_ENOSYS
            }));
        }
        None => {
            prog.push(insn(JGE_K, 0, 1, NEWEST_SYSCALL + 1));
            prog.push(ret(RET_ENOSYS));
            prog.push(ret(RET_ALLOW));
        }
    }
    Ok(prog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage_policy::linux::{AF_NETLINK, AF_UNIX, AF_VSOCK, TIOCSTI};

    /// The input of a filter (`struct seccomp_data`).
    struct Data {
        nr: u32,
        arch: u32,
        args: [u64; 6],
    }

    /// Runs `prog` on `data`: the subset `build` emits.
    fn run(prog: &[Insn], data: &Data) -> u32 {
        let word = |offset: u32| -> u32 {
            match offset {
                NR => data.nr,
                ARCH => data.arch,
                o => {
                    let i = ((o - 16) / 8) as usize;
                    let v = data.args[i];
                    if (o - 16) % 8 == 0 {
                        v as u32
                    } else {
                        (v >> 32) as u32
                    }
                }
            }
        };
        let (mut pc, mut a) = (0usize, 0u32);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                LD_W_ABS => a = word(i.k),
                ALU_AND_K => a &= i.k,
                JMP_JA => pc += i.k as usize,
                JEQ_K | JGE_K | JSET_K => {
                    let taken = match i.code {
                        JEQ_K => a == i.k,
                        JGE_K => a >= i.k,
                        _ => a & i.k != 0,
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                RET_K => return i.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    fn call(syscall: Syscall, args: [u64; 6]) -> Data {
        Data {
            nr: NATIVE.number(&syscall).unwrap().unwrap(),
            arch: NATIVE.audit,
            args,
        }
    }

    fn rule(syscall: Syscall, condition: Condition) -> SeccompRule {
        SeccompRule::new(syscall, condition, Action::Eperm, None)
    }

    const EPERM: u32 = RET_ERRNO | libc::EPERM as u32;

    #[test]
    fn every_condition_gives_its_verdict() {
        let rules = vec![
            rule(Syscall::Ptrace, Condition::Always),
            rule(
                Syscall::Socket,
                Condition::SocketFamily(vec![AF_NETLINK, AF_VSOCK]),
            ),
            rule(
                Syscall::Ioctl,
                Condition::IoctlCommand(vec![TIOCSTI, 0x541c]),
            ),
            rule(Syscall::Clone, Condition::CloneNewNamespace),
            SeccompRule::new(Syscall::Clone3, Condition::Always, Action::Enosys, None),
        ];
        let prog = build(&rules, None, &NATIVE, false).unwrap();
        let v = |s: Syscall, args: [u64; 6]| run(&prog, &call(s, args));
        assert_eq!(v(Syscall::Ptrace, [0; 6]), EPERM);
        assert_eq!(
            v(Syscall::Socket, [u64::from(AF_NETLINK), 0, 0, 0, 0, 0]),
            EPERM
        );
        assert_eq!(
            v(Syscall::Socket, [u64::from(AF_VSOCK), 0, 0, 0, 0, 0]),
            EPERM
        );
        assert_eq!(v(Syscall::Socket, [2, 1, 0, 0, 0, 0]), RET_ALLOW);
        assert_eq!(v(Syscall::Ioctl, [0, TIOCSTI, 0, 0, 0, 0]), EPERM);
        // The kernel ignores the high half of the command; so does the filter.
        assert_eq!(
            v(Syscall::Ioctl, [0, (1 << 32) | TIOCSTI, 0, 0, 0, 0]),
            EPERM
        );
        assert_eq!(v(Syscall::Ioctl, [0, 0x5401, 0, 0, 0, 0]), RET_ALLOW);
        assert_eq!(v(Syscall::Clone, [0x1000_0000, 0, 0, 0, 0, 0]), EPERM);
        assert_eq!(v(Syscall::Clone, [0x0001_0f00, 0, 0, 0, 0, 0]), RET_ALLOW);
        assert_eq!(v(Syscall::Clone3, [0; 6]), RET_ERRNO | libc::ENOSYS as u32);
        assert_eq!(v(Syscall::Kill, [0; 6]), RET_ALLOW);
    }

    #[test]
    fn truncation_needs_write_access() {
        let rules = vec![rule(
            Syscall::Openat,
            Condition::TruncWithoutWrite { flags_arg: 2 },
        )];
        let prog = build(&rules, None, &NATIVE, false).unwrap();
        let v = |flags: i32| {
            let flags = u64::from(flags as u32);
            run(&prog, &call(Syscall::Openat, [0, 0, flags, 0, 0, 0]))
        };
        let (rd, wr, rw) = (libc::O_RDONLY, libc::O_WRONLY, libc::O_RDWR);
        let trunc = libc::O_TRUNC;
        assert_eq!(trunc as u32, O_TRUNC);
        assert_eq!(v(rd | trunc), EPERM);
        assert_eq!(v(3 | trunc), EPERM);
        assert_eq!(v(rd | trunc | libc::O_CLOEXEC | libc::O_NOFOLLOW), EPERM);
        assert_eq!(v(wr | trunc | libc::O_CREAT), RET_ALLOW);
        assert_eq!(v(rw | trunc), RET_ALLOW);
        assert_eq!(v(rd | libc::O_CLOEXEC), RET_ALLOW);
        assert_eq!(v(3), RET_ALLOW);
    }

    #[test]
    fn processes_and_unix_sockets() {
        let rules = vec![
            rule(Syscall::Clone, Condition::CloneWithoutThread),
            rule(
                Syscall::Socket,
                Condition::SocketFamilyExcept(vec![AF_UNIX]),
            ),
        ];
        let prog = build(&rules, None, &NATIVE, false).unwrap();
        let v = |s: Syscall, args: [u64; 6]| run(&prog, &call(s, args));
        assert_eq!(v(Syscall::Clone, [0x11, 0, 0, 0, 0, 0]), EPERM);
        assert_eq!(
            v(Syscall::Clone, [u64::from(CLONE_THREAD), 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        assert_eq!(
            v(Syscall::Socket, [u64::from(AF_UNIX), 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        assert_eq!(v(Syscall::Socket, [2, 0, 0, 0, 0, 0]), EPERM);
    }

    /// The socket and flag conditions of a supervised network decide
    /// exactly as `Condition::matches`, over every family, type (with
    /// flags) and protocol that matters.
    #[test]
    fn supervised_network_conditions_agree_with_matches() {
        let families = [0u64, 1, 2, 10, 16, 17, 40, 2 | (1 << 32)];
        let kinds = [
            0u64,
            1,
            2,
            3,
            5,
            1 | 0o4000,
            1 | 0o2000000,
            2 | 0o4000,
            0x11,
        ];
        let protocols = [0u64, 1, 6, 17, 132, 262, 6 | (1 << 32)];
        for unix in [false, true] {
            let r = rule(Syscall::Socket, Condition::SocketNotTcp { unix });
            let prog = build(std::slice::from_ref(&r), None, &NATIVE, false).unwrap();
            let mut allowed = 0;
            for &f in &families {
                for &k in &kinds {
                    for &p in &protocols {
                        let args = [f, k, p, 0, 0, 0];
                        let filtered = run(&prog, &call(Syscall::Socket, args)) == EPERM;
                        assert_eq!(r.condition.matches(&args), filtered, "{unix} {args:?}");
                        allowed += usize::from(!filtered);
                    }
                }
            }
            assert!(allowed > 0);
        }
        let r = rule(Syscall::Fcntl, Condition::FileOwnerGroup);
        let prog = build(std::slice::from_ref(&r), None, &NATIVE, false).unwrap();
        // 9 is `F_GETOWN`.
        for command in [F_SETOWN, 4, 9] {
            for owner in [0i32, 1, i32::MAX, -1, -4242, i32::MIN] {
                // As a C `int` arrives: zero- or sign-extended.
                for raw in [u64::from(owner.cast_unsigned()), i64::from(owner) as u64] {
                    let args = [3, u64::from(command), raw, 0, 0, 0];
                    let filtered = run(&prog, &call(Syscall::Fcntl, args)) == EPERM;
                    assert_eq!(r.condition.matches(&args), filtered, "{command} {owner}");
                    assert_eq!(filtered, command == F_SETOWN && owner < 0);
                }
            }
        }
        let mask = procage_policy::linux::MSG_FASTOPEN;
        for (syscall, n) in [
            (Syscall::Sendto, 3u8),
            (Syscall::Sendmsg, 2),
            (Syscall::Sendmmsg, 3),
        ] {
            let r = rule(syscall.clone(), Condition::FlagsAny { arg: n, mask });
            let prog = build(std::slice::from_ref(&r), None, &NATIVE, false).unwrap();
            for flags in [
                0u64,
                0x40,
                u64::from(mask),
                u64::from(mask) | 0x4000,
                1 << 61,
            ] {
                let mut args = [0u64; 6];
                args[usize::from(n)] = flags;
                let filtered = run(&prog, &call(syscall.clone(), args)) == EPERM;
                assert_eq!(r.condition.matches(&args), filtered, "{syscall} {flags:#x}");
                assert_eq!(filtered, flags as u32 & mask != 0);
            }
        }
    }

    #[test]
    fn a_foreign_architecture_is_killed() {
        let prog = build(&[], None, &NATIVE, false).unwrap();
        let mut data = call(Syscall::Kill, [0; 6]);
        assert_eq!(run(&prog, &data), RET_ALLOW);
        data.arch = 0x4000_0003; // i386
        assert_eq!(run(&prog, &data), RET_KILL_PROCESS);
    }

    #[test]
    fn x32_calls_are_killed_where_they_exist() {
        let prog = build(&[], None, &NATIVE, false).unwrap();
        let data = Data {
            nr: X32_BIT | 39,
            arch: NATIVE.audit,
            args: [0; 6],
        };
        // Elsewhere the number is just above the table.
        let expected = if NATIVE.kill_x32 {
            RET_KILL_PROCESS
        } else {
            RET_ENOSYS
        };
        assert_eq!(run(&prog, &data), expected);
    }

    /// x86_64, whatever the host: its x32 check runs on aarch64 builds too.
    const X86_64: Arch = Arch {
        audit: 0xc000_003e,
        kill_x32: true,
        syscalls: SyscallArch::X86_64,
    };

    #[test]
    fn an_x86_64_filter_kills_x32_and_i386_calls() {
        let prog = build(&[], None, &X86_64, false).unwrap();
        let x32 = Data {
            nr: X32_BIT | 39,
            arch: X86_64.audit,
            args: [0; 6],
        };
        assert_eq!(run(&prog, &x32), RET_KILL_PROCESS);
        let i386 = Data {
            nr: 26,
            arch: 0x4000_0003,
            args: [0; 6],
        };
        assert_eq!(run(&prog, &i386), RET_KILL_PROCESS);
        let native = Data {
            nr: 39,
            arch: X86_64.audit,
            args: [0; 6],
        };
        assert_eq!(run(&prog, &native), RET_ALLOW);
    }

    /// The filter of every policy denies the hard-deny syscalls, including
    /// the mount family, whose kernel errno cannot be told apart from a
    /// missing privilege.
    /// Policies that together use every rule origin and condition.
    fn varied_plans() -> Vec<Vec<SeccompRule>> {
        use procage_policy::{
            Lifetime, LowerOptions, Network, Plan, Policy, Signals, Target, Tier, lower,
        };
        let mut policies = vec![Policy::default()];
        let mut p = Policy::default();
        p.process.fork = true;
        p.process.lifetime = Lifetime::Run;
        p.process.signals = Signals::None;
        p.net = Network::None;
        p.ipc
            .unix_sockets
            .push(procage_policy::AbsPath::new("/run/x.sock").unwrap());
        policies.push(p.clone());
        p.net = Network::Loopback(procage_policy::Ports::Any);
        policies.push(p.clone());
        p.ipc.unix_sockets.clear();
        p.net = Network::Proxy(procage_policy::Allowlist::new(["crates.io"]).unwrap());
        policies.push(p.clone());
        // T2 below ABI 6: signals and `F_SETOWN` go to the supervisor.
        p.process.signals = Signals::SelfAndChildren;
        policies.push(p);
        let mut out = Vec::new();
        for policy in &policies {
            for tier in [Tier::T1, Tier::T2] {
                for abi in [1, 2, 6, 8, 9] {
                    let target = Target::Linux {
                        tier,
                        landlock_abi: abi,
                    };
                    let options = LowerOptions::default().accept_spawn_snapshot();
                    if let Ok(Plan::Linux(plan)) = lower(policy, target, &options) {
                        out.push(plan.seccomp);
                    }
                }
            }
        }
        assert!(out.len() >= 8, "{}", out.len());
        out
    }

    /// The notifying filter is the plain one with every `EPERM` verdict
    /// replaced, and nothing else.
    #[test]
    fn notifying_changes_only_eperm_verdicts() {
        let mut replaced = 0;
        for rules in varied_plans() {
            let plain = build(&rules, None, &NATIVE, false).unwrap();
            let notify = build(&rules, None, &NATIVE, true).unwrap();
            assert_eq!(plain.len(), notify.len());
            for (p, n) in plain.iter().zip(&notify) {
                if p != n {
                    assert_eq!((p.code, p.k), (RET_K, EPERM));
                    assert_eq!((n.code, n.k), (RET_K, libc::SECCOMP_RET_USER_NOTIF));
                    replaced += 1;
                }
            }
            assert!(
                notify
                    .iter()
                    .all(|i| i.k != RET_ERRNO | libc::EPERM as u32 || i.code != RET_K)
            );
        }
        assert!(replaced > 0);
    }

    /// `Condition::matches`, which names the rule behind a notification,
    /// decides exactly as the filter on edge and pseudo-random arguments.
    #[test]
    fn matches_agrees_with_the_filter() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let edges = [
            0u64,
            1,
            2,
            3,
            TIOCSTI,
            8,
            15,
            0x8901,
            u64::from(O_TRUNC),
            u64::from(O_TRUNC | 1),
            u64::from(O_TRUNC | 2),
            u64::from(O_TRUNC | 3),
            u64::from(CLONE_THREAD),
            u64::from(CLONE_NEW_ANY),
            0x1000_0000,
            1 << 32,
            u64::MAX,
        ];
        let mut checked = 0;
        for rules in varied_plans() {
            for rule in rules
                .iter()
                .filter(|r| matches!(r.action, Action::Eperm | Action::Supervise))
            {
                let Ok(Some(_)) = NATIVE.number(&rule.syscall) else {
                    continue;
                };
                let prog = build(std::slice::from_ref(rule), None, &NATIVE, false).unwrap();
                for i in 0..200 {
                    let mut args = [0u64; 6];
                    for a in &mut args {
                        *a = if i < edges.len() * 2 {
                            edges[(i + checked) % edges.len()]
                        } else {
                            next()
                        };
                    }
                    let filtered = run(&prog, &call(rule.syscall.clone(), args)) != RET_ALLOW;
                    assert_eq!(
                        rule.condition.matches(&args),
                        filtered,
                        "{rule:?} {args:x?}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn every_policy_denies_the_hard_deny_syscalls() {
        use procage_policy::{LowerOptions, Plan, Policy, Target, Tier, lower};
        for tier in [Tier::T1, Tier::T2] {
            let target = Target::Linux {
                tier,
                landlock_abi: 8,
            };
            let Plan::Linux(plan) =
                lower(&Policy::default(), target, &LowerOptions::default()).unwrap()
            else {
                panic!("a Linux plan");
            };
            let prog = build(&plan.seccomp, None, &NATIVE, false).unwrap();
            for name in [
                "mount",
                "umount2",
                "pivot_root",
                "open_tree",
                "move_mount",
                "fsopen",
                "fsmount",
                "unshare",
                "setns",
                "ptrace",
                "process_vm_readv",
                "process_vm_writev",
                "pidfd_getfd",
                "kcmp",
                "io_uring_setup",
                "io_uring_enter",
                "io_uring_register",
                "bpf",
                "perf_event_open",
                "userfaultfd",
                "keyctl",
                "add_key",
                "request_key",
            ] {
                let s = Syscall::from_name(name).unwrap();
                assert_eq!(run(&prog, &call(s, [0; 6])), EPERM, "{tier}: {name}");
            }
            assert_eq!(
                run(&prog, &call(Syscall::Clone, [0x1000_0000, 0, 0, 0, 0, 0])),
                EPERM,
                "{tier}: clone(CLONE_NEWUSER)"
            );
            assert_eq!(
                run(&prog, &call(Syscall::Clone3, [0; 6])),
                RET_ERRNO | libc::ENOSYS as u32,
                "{tier}: clone3"
            );
            assert_eq!(
                run(&prog, &call(Syscall::Ioctl, [0, TIOCSTI, 0, 0, 0, 0])),
                EPERM,
                "{tier}: TIOCSTI"
            );
        }
    }

    #[test]
    fn every_table_call_can_be_denied() {
        let acct = Syscall::from_name("acct").unwrap();
        let prog = build(
            &[rule(acct.clone(), Condition::Always)],
            None,
            &NATIVE,
            false,
        )
        .unwrap();
        let nr = NATIVE.number(&acct).unwrap().unwrap();
        assert_ne!(
            run(
                &prog,
                &Data {
                    nr,
                    arch: NATIVE.audit,
                    args: [0; 6]
                }
            ),
            RET_ALLOW
        );
    }

    #[test]
    fn every_known_syscall_has_a_number_or_none() {
        for name in [
            "add_key",
            "bpf",
            "clone",
            "clone3",
            "fork",
            "fsmount",
            "fsopen",
            "ioctl",
            "io_uring_enter",
            "io_uring_register",
            "io_uring_setup",
            "kcmp",
            "keyctl",
            "kill",
            "mount",
            "move_mount",
            "msgctl",
            "msgget",
            "msgrcv",
            "msgsnd",
            "open_tree",
            "perf_event_open",
            "pidfd_getfd",
            "pidfd_send_signal",
            "pivot_root",
            "process_vm_readv",
            "process_vm_writev",
            "ptrace",
            "request_key",
            "rt_sigqueueinfo",
            "rt_tgsigqueueinfo",
            "semctl",
            "semget",
            "semop",
            "semtimedop",
            "setns",
            "setpgid",
            "setsid",
            "shmat",
            "shmctl",
            "shmdt",
            "shmget",
            "socket",
            "tgkill",
            "tkill",
            "umount2",
            "unshare",
            "userfaultfd",
            "vfork",
            "connect",
            "bind",
            "listen",
            "sendto",
            "sendmsg",
            "sendmmsg",
        ] {
            let s = Syscall::from_name(name).unwrap();
            assert!(NATIVE.number(&s).is_ok(), "{name}");
        }
    }

    /// A small deterministic generator (xorshift), so the sets are the same
    /// on every run.
    fn sets() -> Vec<Vec<u32>> {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut sets = vec![
            vec![],
            vec![0],
            vec![NEWEST_SYSCALL],
            (0..=NEWEST_SYSCALL).collect(),
        ];
        for size in [1, 2, 3, 4, 5, 7, 8, 9, 31, 64, 150, 300, 400] {
            let mut set: Vec<u32> = (0..size).map(|_| (next() % 470) as u32).collect();
            set.sort_unstable();
            set.dedup();
            sets.push(set);
        }
        sets
    }

    #[test]
    fn the_allowlist_allows_exactly_its_numbers() {
        for set in sets() {
            for notify in [false, true] {
                let prog = build(&[], Some(&set), &NATIVE, notify).unwrap();
                assert!(prog.len() < 4096, "{}", prog.len());
                let refused = if notify {
                    libc::SECCOMP_RET_USER_NOTIF
                } else {
                    RET_ENOSYS
                };
                for nr in 0..600 {
                    let data = Data {
                        nr,
                        arch: NATIVE.audit,
                        args: [0; 6],
                    };
                    let want = if set.contains(&nr) {
                        RET_ALLOW
                    } else {
                        refused
                    };
                    assert_eq!(run(&prog, &data), want, "nr {nr} in a set of {}", set.len());
                }
            }
            let prog = allowlist_only(&set, &NATIVE, RET_KILL_PROCESS);
            for nr in 0..600 {
                let data = Data {
                    nr,
                    arch: NATIVE.audit,
                    args: [0; 6],
                };
                let want = if set.contains(&nr) {
                    RET_ALLOW
                } else {
                    RET_KILL_PROCESS
                };
                assert_eq!(run(&prog, &data), want, "nr {nr}");
            }
        }
    }

    #[test]
    fn calls_above_the_table_are_enosys_by_default() {
        let prog = build(&[], None, &NATIVE, false).unwrap();
        for nr in [0, NEWEST_SYSCALL] {
            assert_eq!(
                run(
                    &prog,
                    &Data {
                        nr,
                        arch: NATIVE.audit,
                        args: [0; 6]
                    }
                ),
                RET_ALLOW
            );
        }
        for nr in [NEWEST_SYSCALL + 1, 1000, 0x3fff_ffff] {
            assert_eq!(
                run(
                    &prog,
                    &Data {
                        nr,
                        arch: NATIVE.audit,
                        args: [0; 6]
                    }
                ),
                RET_ENOSYS
            );
        }
    }

    #[test]
    fn a_listed_call_keeps_its_deny() {
        let socket = Syscall::Socket;
        let rules = [SeccompRule::new(
            socket.clone(),
            Condition::SocketNotTcp { unix: false },
            Action::Eperm,
            None,
        )];
        let allowed = allowed_numbers(std::slice::from_ref(&socket), START_CALLS, &NATIVE).unwrap();
        let prog = build(&rules, Some(&allowed), &NATIVE, false).unwrap();
        let nr = NATIVE.number(&socket).unwrap().unwrap();
        let udp = Data {
            nr,
            arch: NATIVE.audit,
            args: [2, 2, 0, 0, 0, 0],
        };
        let tcp = Data {
            nr,
            arch: NATIVE.audit,
            args: [2, 1, 0, 0, 0, 0],
        };
        assert_eq!(run(&prog, &udp), RET_ERRNO | libc::EPERM as u32);
        assert_eq!(run(&prog, &tcp), RET_ALLOW);
        for name in START_CALLS {
            let call = Syscall::from_name(name).unwrap();
            if let Some(nr) = NATIVE.number(&call).unwrap() {
                assert!(allowed.contains(&nr), "{name}");
            }
        }
    }

    /// The table agrees with libc wherever libc has the constant.
    #[test]
    fn the_table_agrees_with_libc() {
        use libc::*;
        let pairs: &[(&str, c_long)] = &[
            ("accept4", SYS_accept4),
            ("acct", SYS_acct),
            ("add_key", SYS_add_key),
            ("bind", SYS_bind),
            ("bpf", SYS_bpf),
            ("brk", SYS_brk),
            ("capget", SYS_capget),
            ("chdir", SYS_chdir),
            ("chroot", SYS_chroot),
            ("clock_gettime", SYS_clock_gettime),
            ("clone", SYS_clone),
            ("clone3", SYS_clone3),
            ("close", SYS_close),
            ("close_range", SYS_close_range),
            ("connect", SYS_connect),
            ("dup3", SYS_dup3),
            ("epoll_create1", SYS_epoll_create1),
            ("epoll_pwait", SYS_epoll_pwait),
            ("epoll_pwait2", SYS_epoll_pwait2),
            ("eventfd2", SYS_eventfd2),
            ("execve", SYS_execve),
            ("execveat", SYS_execveat),
            ("exit", SYS_exit),
            ("exit_group", SYS_exit_group),
            ("faccessat2", SYS_faccessat2),
            ("fanotify_init", SYS_fanotify_init),
            ("fcntl", SYS_fcntl),
            ("fsconfig", SYS_fsconfig),
            ("fsmount", SYS_fsmount),
            ("fsopen", SYS_fsopen),
            ("fstat", SYS_fstat),
            ("futex", SYS_futex),
            ("futex_waitv", SYS_futex_waitv),
            ("getdents64", SYS_getdents64),
            ("getrandom", SYS_getrandom),
            ("gettid", SYS_gettid),
            ("init_module", SYS_init_module),
            ("io_uring_enter", SYS_io_uring_enter),
            ("io_uring_register", SYS_io_uring_register),
            ("io_uring_setup", SYS_io_uring_setup),
            ("ioctl", SYS_ioctl),
            ("kcmp", SYS_kcmp),
            ("kexec_load", SYS_kexec_load),
            ("keyctl", SYS_keyctl),
            ("kill", SYS_kill),
            ("landlock_add_rule", SYS_landlock_add_rule),
            ("landlock_create_ruleset", SYS_landlock_create_ruleset),
            ("landlock_restrict_self", SYS_landlock_restrict_self),
            ("listen", SYS_listen),
            ("madvise", SYS_madvise),
            ("memfd_create", SYS_memfd_create),
            ("memfd_secret", SYS_memfd_secret),
            ("mmap", SYS_mmap),
            ("mount", SYS_mount),
            ("mount_setattr", SYS_mount_setattr),
            ("move_mount", SYS_move_mount),
            ("mprotect", SYS_mprotect),
            ("mseal", SYS_mseal),
            ("msgctl", SYS_msgctl),
            ("msgget", SYS_msgget),
            ("munmap", SYS_munmap),
            ("name_to_handle_at", SYS_name_to_handle_at),
            ("newfstatat", SYS_newfstatat),
            ("open_tree", SYS_open_tree),
            ("openat", SYS_openat),
            ("openat2", SYS_openat2),
            ("perf_event_open", SYS_perf_event_open),
            ("personality", SYS_personality),
            ("pidfd_getfd", SYS_pidfd_getfd),
            ("pidfd_open", SYS_pidfd_open),
            ("pidfd_send_signal", SYS_pidfd_send_signal),
            ("pipe2", SYS_pipe2),
            ("pivot_root", SYS_pivot_root),
            ("ppoll", SYS_ppoll),
            ("prctl", SYS_prctl),
            ("pread64", SYS_pread64),
            ("prlimit64", SYS_prlimit64),
            ("process_madvise", SYS_process_madvise),
            ("process_mrelease", SYS_process_mrelease),
            ("process_vm_readv", SYS_process_vm_readv),
            ("process_vm_writev", SYS_process_vm_writev),
            ("ptrace", SYS_ptrace),
            ("quotactl_fd", SYS_quotactl_fd),
            ("read", SYS_read),
            ("readlinkat", SYS_readlinkat),
            ("reboot", SYS_reboot),
            ("recvfrom", SYS_recvfrom),
            ("recvmsg", SYS_recvmsg),
            ("renameat2", SYS_renameat2),
            ("request_key", SYS_request_key),
            ("rseq", SYS_rseq),
            ("rt_sigaction", SYS_rt_sigaction),
            ("rt_sigreturn", SYS_rt_sigreturn),
            ("rt_tgsigqueueinfo", SYS_rt_tgsigqueueinfo),
            ("seccomp", SYS_seccomp),
            ("semtimedop", SYS_semtimedop),
            ("sendmmsg", SYS_sendmmsg),
            ("sendmsg", SYS_sendmsg),
            ("sendto", SYS_sendto),
            ("set_mempolicy_home_node", SYS_set_mempolicy_home_node),
            ("set_robust_list", SYS_set_robust_list),
            ("setns", SYS_setns),
            ("setpgid", SYS_setpgid),
            ("setsid", SYS_setsid),
            ("shmat", SYS_shmat),
            ("sigaltstack", SYS_sigaltstack),
            ("socket", SYS_socket),
            ("statx", SYS_statx),
            ("swapon", SYS_swapon),
            ("tgkill", SYS_tgkill),
            ("tkill", SYS_tkill),
            ("umount2", SYS_umount2),
            ("unshare", SYS_unshare),
            ("userfaultfd", SYS_userfaultfd),
            ("wait4", SYS_wait4),
            ("waitid", SYS_waitid),
            ("write", SYS_write),
        ];
        for (name, nr) in pairs {
            let call = Syscall::from_name(name).unwrap();
            assert_eq!(NATIVE.number(&call), Ok(Some(*nr as u32)), "{name}");
        }
        #[cfg(target_arch = "x86_64")]
        for (name, nr) in [
            ("open", SYS_open),
            ("fork", SYS_fork),
            ("vfork", SYS_vfork),
            ("stat", SYS_stat),
            ("arch_prctl", SYS_arch_prctl),
            ("access", SYS_access),
        ] {
            assert_eq!(
                NATIVE.number(&Syscall::from_name(name).unwrap()),
                Ok(Some(nr as u32)),
                "{name}"
            );
        }
    }
}
