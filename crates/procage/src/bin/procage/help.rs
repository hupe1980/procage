//! The help texts, written by hand and pinned by golden tests.

pub const TOP: &str = "\
procage: try, check and script a sandbox policy from the shell

Usage: procage <COMMAND> [ARGS]

Commands:
  run       Run a command in a cage; show what was denied and why
  check     Is a policy valid, and can this host (or a target) enforce it?
  explain   Why a path is allowed or denied, and the edit that changes it
  diff      What one policy allows that another does not, per target
  lower     Print the Seatbelt profile or the Linux plan (diagnostic)
  schema    Print the policy format's JSON Schema
  preset    List the presets, or print one as a policy file
  help      Print help for a command

Examples:
  procage run --preset agent_workspace --workspace . -- make test
  procage check policy.json --target linux-t2
  procage explain -p policy.json write ~/.ssh/config
  procage diff old.json new.json

The command is optional: the procage library needs no helper binary. It
reads no configuration file and no environment variable; everything comes
from its arguments and the files they name.

Run 'procage help <COMMAND>' for its options and exit codes.
Docs: https://hupe1980.github.io/procage/docs/cli/
";

pub const RUN: &str = "\
procage run: run a command in a cage, pass its status through, and show
what the cage denied with the change that would allow each denial

Usage: procage run (-p POLICY | --preset NAME [--workspace DIR])
                   [OPTIONS] -- COMMAND [ARG]...

Policy:
  -p, --policy FILE      A policy file (format version 2); - for stdin
  --preset NAME          A preset, e.g. agent_workspace
  --workspace DIR        The preset's workspace (. for this directory)

Additions (each listed after the run and in the report):
  --read PATH            Let the command read PATH and below
  --write PATH           Let the command read and write PATH and below
  --allow-host HOST      Add HOST to the policy's proxy allowlist
  --grant NAME=PATH      Bind a grant the policy declares

Consent (nothing is weakened unless named):
  --relax NAME           Accept a relaxation where the host cannot enforce:
                         leave-out-protect, leave-out-hide, no-unix-sockets,
                         signals-same-user, no-loopback, no-data-limit,
                         no-run-memory-limit, waive:CLASS
  --accept CONSTRUCT     Accept an approximation by construct name, or
                         spawn-snapshot for every spawn-snapshot construct

Run:
  -C, --cwd DIR          The command's directory (default: the policy's
                         workdir, else this directory)
  --cgroup DIR           Linux: your cgroup v2 directory for the run's own,
                         which limits.run_memory_bytes needs; a relative
                         path starts at this process's cgroup (.. in a
                         systemd service with DelegateSubgroup=)
  --profile-cache DIR    macOS: keep compiled policies in DIR, so that later
                         runs start faster. DIR must be yours alone: who can
                         write it decides what your runs may do
  --no-violations        Do not record denials
  --receipt FILE         Write the run's receipt (JSON) to FILE
  --report FILE          Write the run report (JSON) to FILE
  -q, --quiet            No summary after the run
  --dry-run              Print the effective policy as JSON; run nothing
  -h, --help             Print this help

The summary goes to standard error after the command exits. The command's
standard input, output and error are yours. FILE must be a path the cage
does not let the command write; it is opened before the command starts,
without following a link, with mode 0600.

Signals: the first SIGINT, SIGTERM or SIGHUP is passed to the command; a
second one ends the run at once. When the command exits, every process
left in the run is ended.

Exit status:
  the command's own status (0-255)
  128+N  the command was ended by signal N (or procage ended the run after
         receiving signal N)
  125    procage could not start the command under the cage (usage, an
         invalid policy, a capability gap, an unsafe report path)
  126    the program cannot be executed (not executable, or the policy
         does not let the command execute it)
  127    the program was not found
";

pub const CHECK: &str = "\
procage check: is a policy valid, and can this host (or a target) enforce
it as written? If not, each gap with the argument that accepts it and what
would lift it.

Usage: procage check (POLICY | --preset NAME [--workspace DIR]) [OPTIONS]

Options:
  POLICY                 A policy file; - for stdin
  --preset NAME          A preset (with --workspace DIR)
  --target T             Lower for T without probing: macos, linux-t1,
                         linux-t2, optionally :ABI (Landlock; default 11).
                         Without it: this host, as run would build the cage
  --relax NAME           Accept a relaxation (see procage help run)
  --accept CONSTRUCT     Accept an approximation (see procage help run)
  --cgroup DIR           The runs' cgroup directory (see procage help run)
  --profile-cache DIR    Keep compiled policies in DIR (see procage help run)
  --json                 One JSON document on standard output
  -h, --help             Print this help

Exit status:
  0  enforceable (as written, or with what you accepted)
  1  capability gaps remain, or this host cannot cage
  2  the document is invalid, or a usage error
";

pub const EXPLAIN: &str = "\
procage explain: why the caged command may or may not read, write or
execute a path, by which rule, and the narrowest policy edit that would
allow a denied one

Usage: procage explain (-p POLICY | --preset NAME [--workspace DIR])
                       [OPTIONS] read|write|exec PATH

Options:
  -p, --policy FILE      A policy file; - for stdin
  --preset NAME          A preset (with --workspace DIR)
  --target T             Answer for T with PATH as written (made canonical
                         for T); without it, this host resolves PATH as a
                         spawn would
  --grant NAME=PATH      Bind a grant as a spawn would
  --relax NAME           Accept a relaxation (see procage help run)
  --accept CONSTRUCT     Accept an approximation (see procage help run)
  --cgroup DIR           The runs' cgroup directory (see procage help run)
  --profile-cache DIR    Keep compiled policies in DIR (see procage help run)
  --json                 One JSON document on standard output
  -h, --help             Print this help

The answer follows the lowered policy; procage's oracle tests check it
against the kernel for read, write and exec.

Exit status:
  0  allowed
  1  denied
  2  an error, or not modelled
";

pub const DIFF: &str = "\
procage diff: what NEW allows that OLD does not, and the reverse, per
target, from the lowered plans

Usage: procage diff OLD NEW [OPTIONS]

Options:
  OLD, NEW               Policy files; one may be - for stdin
  --target T             Compare on T (repeatable); default: macos,
                         linux-t1 and linux-t2, skipping a target where a
                         policy does not lower (listed as not compared)
  --accept CONSTRUCT     Accept an approximation (see procage help run)
  --json                 One JSON document on standard output
  -h, --help             Print this help

Exit status:
  0  no difference
  1  differences
  2  an error, or no target could be compared (with --target: any)
";

pub const LOWER: &str = "\
procage lower: print what a policy lowers to: the Seatbelt profile for
macOS, the plan for Linux. Diagnostic output; it may change in any release.

Usage: procage lower (POLICY | -p POLICY | --preset NAME [--workspace DIR])
                     [--target T] [--accept CONSTRUCT]...

Options:
  --target T             macos, linux-t1, linux-t2[:ABI]; default: this host
  --accept CONSTRUCT     Accept an approximation (see procage help run)
  -h, --help             Print this help

Exit status: 0 printed, 2 an error (an invalid policy, a capability gap)
";

pub const SCHEMA: &str = "\
procage schema: print the JSON Schema (2020-12) of the policy format

Usage: procage schema [VERSION]

Without VERSION: the schema that accepts every format version this build
reads, with each version's schema bundled, so it validates offline. With
VERSION (2): that version's schema.

Point an editor at it with \"$schema\" in a policy file; the reader ignores
the key:
  { \"$schema\": \"https://hupe1980.github.io/procage/schema/policy.json\",
    \"version\": 2, ... }

The schema is editor support; the library's reader decides what a policy
is (procage check).

Exit status: 0 printed, 2 an unknown version
";

pub const PRESET: &str = "\
procage preset: list the presets, or print one as a
policy file to start from

Usage: procage preset [NAME [--workspace DIR]]

Examples:
  procage preset
  procage preset agent_workspace --workspace . > policy.json

Exit status: 0 printed, 2 an unknown preset
";

/// The help of a subcommand.
pub fn of(command: &str) -> Option<&'static str> {
    Some(match command {
        "run" => RUN,
        "check" => CHECK,
        "explain" => EXPLAIN,
        "diff" => DIFF,
        "lower" => LOWER,
        "schema" => SCHEMA,
        "preset" => PRESET,
        "help" | "" => TOP,
        _ => return None,
    })
}

/// The usage line of a subcommand, for usage errors.
pub fn usage_line(command: &str) -> Option<&'static str> {
    let text = of(command)?;
    text.lines().find(|l| l.starts_with("Usage:"))
}
