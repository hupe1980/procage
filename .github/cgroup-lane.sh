#!/bin/sh
# Runs the tests that need a cgroup v2 subtree of the caller's own (`just
# linux-cgroup`). As root in a throwaway privileged container with its own
# cgroup namespace: builds, sets up what systemd's `Delegate=yes` with
# `DelegateSubgroup=host` gives a service, and runs the tests in it as an
# unprivileged user, exempt from the OOM killer like many a service. With
# arguments it runs those in place of the tests.
set -eu

[ -f /.dockerenv ] || { echo "run this through: just linux-cgroup" >&2; exit 1; }
user=65534
root=/sys/fs/cgroup
own=$root/lane

[ $# -gt 0 ] || set -- cargo test --locked -p procage --features cli --test run_memory --test cli_run
if [ "$1 $2" = "cargo test" ]; then "$@" --no-run; else cargo fetch --locked; fi
mkdir -p "$CARGO_TARGET_DIR"
chown -R $user "$CARGO_TARGET_DIR" "$CARGO_HOME"

# A cgroup that gives its children a controller holds no process itself.
mkdir "$root/init"
for pid in $(cat "$root/cgroup.procs"); do
    echo "$pid" >"$root/init/cgroup.procs" 2>/dev/null || true
done
echo +memory >"$root/cgroup.subtree_control"
mkdir "$own" "$own/host"
echo +memory >"$own/cgroup.subtree_control"
for dir in "$own" "$own/host"; do
    chown $user "$dir" "$dir/cgroup.procs" "$dir/cgroup.subtree_control"
done

echo $$ >"$own/host/cgroup.procs"
echo -1000 >/proc/self/oom_score_adj
export PROCAGE_TEST_CGROUP=..
exec setpriv --reuid=$user --regid=$user --clear-groups --bounding-set=-all \
    "$@"
