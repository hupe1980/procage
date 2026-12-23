+++
title = "Audits"
description = "procage refuses a spawn while a protected file has a hard link elsewhere; the opt-in handoff audit lists trust-handoff files and git directories a run left."
weight = 78

[extra]
seo_title = "Hard-link and handoff audits · procage"
group = "Guides"
nav = "Audits"
+++

Path rules see names. Two things slip past them: a **hard link** that gives a protected file a second name, and a file the child writes that a program **outside** the sandbox later runs or follows.

## Hard links (before every spawn, on by default)

A protected or hidden file with another name can be written or read through it. The other name may lie anywhere, but the file's link count shows it. Before every spawn (and every `Cage::exec`) procage examines the policy's protect and hide targets and the files of the secrets, trust-handoff and persistence classes. When one has a name outside that set, or a literal target has become a symbolic link, the spawn is refused:

```rust
use procage::{CageOptions, LinkAudit, SpawnError};

match cage.spawn(&mut command) {
    Err(SpawnError::HardLinks(found)) => eprintln!("refused: {}", found[0]),
    other => { /* … */ }
}
// Or: list them instead of refusing.
let options = CageOptions::default().with_link_audit(LinkAudit::Report);
```

Names that all lie inside the protected set are not findings (GnuPG's lock files, for example). Large application data and privacy-guarded folders (browser profiles, Mail, Messages, Safari, Cookies) are not examined. No such name can be made during a run: Seatbelt, Landlock and the T1 mounts refuse it. `LinkAudit::Off` turns the check off.

The check costs about 0.5 ms per spawn on macOS, more with many files in the protected places. A cage that writes nothing and reads no file of yours (say, `Base::System` and one input file you just made) gains next to nothing from it: a second name of a protected file would have to lie in a system or tool directory. There `LinkAudit::Off` is right. As soon as the policy reads or writes a tree of yours, keep the check: caching its result would not be safe, since a new hard link changes neither the file's contents nor its modification time.

A store whose files are never rewritten in place can be exempted by name. A local `git clone` hard-links its objects to the source repository's, which with `.git` protected refuses every spawn:

```rust
let options = CageOptions::default().with_link_exemption(workspace.join(".git/objects"));
```

Protected files under an exempt path are not examined (`Audit::links_exempt`); `.git/config`, hooks and hidden files still are. An exempt file linked into a writable tree can be changed through it; `git fsck` detects that.

## What a run left behind (after the run, opt-in)

Trust handoff is a program outside the sandbox running or following what the child wrote. procage denies writes to the known locations; where that cannot hold (a file that did not exist at spawn on Linux, a symbolic link your harness would follow), the handoff audit reports it:

```rust
let options = CageOptions::default().with_handoff_audit();
let mut child = Cage::with_options(&policy, &options)?.spawn(&mut command)?;
child.wait()?;
for finding in child.audit().unwrap().handoff.unwrap_or_default() {
    println!("{finding}"); // ".vscode/settings.json created", "build -> /etc/passwd", …
}
```

It notes before the run the trust-handoff files, symbolic links and git directories of the writable trees, and lists after it what was **created**, **modified**, **linked** or a new **repository**. A git directory is found by name (`.git`) or by layout, whatever its name: a `HEAD` file beside `objects` and `refs` directories, or beside a `commondir` file. Its control files (`config`, `config.worktree`, `commondir`, the files in `hooks`) and every `.git` file are watched, so a bare repository the run prepared, or one whose configuration it changed, is listed. Do not run host git inside a listed directory; run host git on caged output with `safe.bareRepository=explicit` and `core.fsmonitor` off. It walks the trees twice, so it is opt-in. `Child::audit` is `None` until the child exits, and reading it ends the run.

Both audits stay on one device, never follow a link and stop at the walk limit (`CageOptions::with_walk_limit`, default 200,000); past it, or at an entry the caller cannot read, the result says it is incomplete, never clean. A directory another user owns that the caller cannot search (such as `/var/spool/cron/crontabs`) is skipped: nothing in it can be one of the caller's links. Receipts carry the counts, and the paths only with the policy included.
