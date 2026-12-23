# procage — development task runner (https://just.systems). `just ci` mirrors CI.
#
# The kernel facts verify enforcement on the running kernel. They fail (never
# skip) when run inside another Seatbelt sandbox, such as an agent harness:
# run them from a plain terminal (`just test-outside`).

msrv := "1.98.0"
rust_image := "rust:1.99"
# The public API snapshots: rustdoc's JSON (nightly only) through
# cargo-public-api; both are pinned, since their output changes between
# nightlies. Moving either rewrites the snapshots (`just api-update`).
api_nightly := "nightly-2026-11-14"
api_tool := "0.52.0"

default:
    @just --list --unsorted

# Every local quality gate, in order; stops at the first failure.
ci: fmt-check lint test doc package-docs deny msrv no-std features semver api planning-paths workflows formula versions readme examples

# `ci` plus the Linux facts and tests in containers.
ci-all: ci kf-linux kf-linux-t1 linux linux-egress linux-cgroup linux-t1 linux-no-pidfd linux-no-ipv6

fmt:
    cargo fmt --all

fmt-check:
    @echo "==> gate: fmt-check"
    cargo fmt --all --check

lint:
    @echo "==> gate: lint"
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo clippy --workspace --all-targets --all-features --target aarch64-unknown-linux-gnu -- -D warnings
    cargo clippy --workspace --all-targets --all-features --target x86_64-unknown-linux-musl -- -D warnings
    cargo clippy -p procage --all-targets -- -D warnings
    cargo clippy -p procage --all-targets --target aarch64-unknown-linux-gnu -- -D warnings
    # Run only when named, so `--all-targets` leaves it out.
    cargo clippy -p procage --test run_memory --target aarch64-unknown-linux-gnu -- -D warnings
    # The fuzz targets are their own workspace; check that they still build.
    cargo check --manifest-path crates/procage-policy/fuzz/Cargo.toml --bins
    cargo check --manifest-path crates/procage-proxy/fuzz/Cargo.toml --bins
    cargo check --manifest-path crates/procage/fuzz/Cargo.toml --bins

# Unit tests, doc tests and the kernel facts.
test:
    @echo "==> gate: test"
    cargo test --workspace
    cargo test -p procage-policy --all-features
    cargo test -p procage --features tokio,proxy --lib --test tokio --test proxy
    cargo test -p procage --features cli --bin procage --test cli --test cli_run --test cli_schema

# Spawn latency against a plain spawn and sandbox-exec or bwrap; run outside any sandbox.
bench *ARGS:
    cargo bench -p procage --features proxy --bench spawn -- {{ARGS}}

# The kernel facts only; pass an id prefix to filter, e.g. `just facts KF-M1`.
facts *FILTER:
    cargo test -p procage-kernel-facts --test kernel_facts -- {{FILTER}}

# The kernel facts, with a reminder of where they must run.
test-outside:
    @echo "Run this from a terminal that is not inside an agent sandbox (Claude Code, Codex, sandbox-exec):"
    @echo "the report header must say 'sandboxed: no', or every enforcement fact fails."
    just facts

# Runs one fuzz target of the policy crate, or of `crate` (nightly
# toolchain, cargo-fuzz). The host target is explicit: a prebuilt cargo-fuzz
# defaults to its own (musl).
fuzz target="quote" secs="60" crate="procage-policy":
    cd crates/{{crate}} && cargo +nightly fuzz run --target "$(rustc +nightly -vV | sed -n 's/^host: //p')" {{target}} -- -max_total_time={{secs}}

# Runs every fuzz target.
fuzz-all secs="60":
    just fuzz quote {{secs}}
    just fuzz glob {{secs}}
    just fuzz format {{secs}}
    just fuzz lower {{secs}}
    just fuzz elf {{secs}}
    just fuzz sockaddr {{secs}}
    just fuzz host {{secs}} procage-proxy
    just fuzz bulk {{secs}} procage

# Bisects the rule count where libsandbox starts to abort (slow, opt-in).
bisect:
    PROCAGE_KF_BISECT=1 just facts KF-M24

doc:
    @echo "==> gate: doc"
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --target aarch64-unknown-linux-gnu

# The published packages (procage and its companions procage-policy and
# procage-proxy) contain the threat model, and the docs build from the packages
# alone (outside the workspace), with every feature.
package-docs:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: package-docs"
    cargo package -p procage --allow-dirty --list | grep -qx THREAT_MODEL.md \
        || { echo "THREAT_MODEL.md is not in the package" >&2; exit 1; }
    for file in schema/policy.json schema/policy-v2.json src/bin/procage/main.rs; do
        cargo package -p procage --allow-dirty --list | grep -qx "$file" \
            || { echo "$file is not in the package" >&2; exit 1; }
    done
    cargo package -p procage -p procage-policy -p procage-proxy --allow-dirty --no-verify --quiet
    version=$(cargo pkgid -p procage | sed 's/.*[#@]//')
    policy=$(cargo pkgid -p procage-policy | sed 's/.*[#@]//')
    proxy=$(cargo pkgid -p procage-proxy | sed 's/.*[#@]//')
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    tar -xzf "target/package/procage-$version.crate" -C "$dir"
    tar -xzf "target/package/procage-policy-$policy.crate" -C "$dir"
    tar -xzf "target/package/procage-proxy-$proxy.crate" -C "$dir"
    (cd "$dir/procage-$version" && RUSTDOCFLAGS="-D warnings" CARGO_TARGET_DIR="$dir/target" \
        cargo doc --no-deps --quiet --all-features \
        --config "patch.crates-io.procage-policy.path=\"$dir/procage-policy-$policy\"" \
        --config "patch.crates-io.procage-proxy.path=\"$dir/procage-proxy-$proxy\"")
    test -f "$dir/target/doc/procage/threat_model/index.html"
    if [[ "$(uname -s)" == Darwin ]]; then test -f "$dir/target/doc/procage/macos/index.html"; fi

deny:
    @echo "==> gate: deny"
    cargo deny --workspace check

# The MSRV is at most the stable release two before the newest (N-2): the
# workspace builds with it on both systems.
msrv:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: msrv"
    other=aarch64-unknown-linux-gnu
    [[ "$(uname -s)" == Darwin ]] || other=aarch64-apple-darwin
    declared=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)
    [[ "{{msrv}}" == "$declared".* ]] || { echo "Cargo.toml says rust-version $declared, the justfile {{msrv}}" >&2; exit 1; }
    cargo +{{msrv}} check --workspace --all-targets --all-features
    cargo +{{msrv}} check --workspace --all-targets --all-features --target "$other"

# The policy crate must build without std (bare-metal target), with and
# without its data format.
no-std:
    @echo "==> gate: no-std"
    cargo build -p procage-policy --target thumbv7em-none-eabihf
    cargo build -p procage-policy --target thumbv7em-none-eabihf --features serde

# By default procage has the proxy and no async runtime; without default
# features, neither. Each combination builds.
features:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: features"
    if cargo tree -p procage -e normal --target all --prefix none | grep -E '^(tokio|mio|futures[a-z-]*) '; then
        echo "the default build depends on an async crate" >&2; exit 1
    fi
    cargo tree -p procage -e normal --target all --prefix none | grep -q '^procage-proxy '
    if cargo tree -p procage -e normal --target all --prefix none --no-default-features | grep -E '^(tokio|mio|futures[a-z-]*|procage-proxy) '; then
        echo "the build without default features depends on an optional crate" >&2; exit 1
    fi
    cargo tree -p procage -e normal --target all --prefix none --features tokio | grep -q '^tokio '
    for features in "" "--no-default-features" "--no-default-features --features tokio" "--features tokio"; do
        cargo check -q -p procage $features
        cargo check -q -p procage $features --target aarch64-unknown-linux-gnu
    done
    # The command (feature cli) adds no crate to the library's graph; the
    # schema validator is a test dependency only.
    extra=$(comm -3 <(cargo tree -p procage -e normal --target all --prefix none | sed 's/ (\*)//' | sort -u) \
        <(cargo tree -p procage -e normal --target all --prefix none --features cli | sed 's/ (\*)//' | sort -u) || true)
    if [[ -n "$extra" ]]; then
        echo "the cli feature changes the library's graph: $extra" >&2; exit 1
    fi
    if cargo tree -p procage -e normal --target all --prefix none --no-default-features --features cli | grep -E '^(boon|tokio|mio) '; then
        echo "the cli feature depends on a test or async crate" >&2; exit 1
    fi
    cargo check -q -p procage --features cli --bin procage --target aarch64-unknown-linux-gnu
    # Without the proxy feature a proxy policy builds no cage.
    cargo test -q --locked -p procage --no-default-features --test portable

# Before 1.0 a minor release may break (0.x). cargo-semver-checks names
# that bump (0.8 to 0.9) `major`; the check still lists what changed
# against the published version.
semver:
    @echo "==> gate: semver"
    cargo semver-checks -p procage --release-type major

# The public API of the published crates, per docs.rs target, equals the
# committed snapshots: every API change is a reviewed diff.
api:
    @just _api check

# Rewrites the public API snapshots.
api-update:
    @just _api update

# Rewrites every golden file: the API snapshots, the error messages and the
# command's help texts.
bless: api-update
    PROCAGE_BLESS=1 cargo test -q -p procage-policy --features serde --lib golden
    PROCAGE_BLESS=1 cargo test -q -p procage-proxy --lib golden
    PROCAGE_BLESS=1 cargo test -q -p procage --lib golden
    PROCAGE_BLESS=1 cargo test -q -p procage --features cli --test cli help_texts

_api mode:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: api"
    nightly={{api_nightly}}
    targets=(aarch64-apple-darwin x86_64-unknown-linux-gnu)
    installed=$(rustup +"$nightly" target list --installed 2>/dev/null || true)
    tool=$(cargo public-api --version 2>/dev/null || true)
    for t in "${targets[@]}"; do
        if ! grep -qx "$t" <<< "$installed" || [[ "$tool" != "cargo-public-api {{api_tool}}" ]]; then
            echo "the API gate needs $nightly with both targets and cargo-public-api {{api_tool}}:" >&2
            echo "  rustup toolchain install $nightly --profile minimal --target ${targets[0]},${targets[1]}" >&2
            echo "  cargo install --locked cargo-public-api@{{api_tool}}" >&2
            exit 1
        fi
    done
    # crate, features, snapshot per target (one file: the API must not differ).
    jobs=(
        "procage-policy serde,std crates/procage-policy/public-api.txt crates/procage-policy/public-api.txt"
        "procage-proxy - crates/procage-proxy/public-api.txt crates/procage-proxy/public-api.txt"
        "procage tokio,proxy crates/procage/public-api-macos.txt crates/procage/public-api-linux.txt"
    )
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    status=0
    written=()
    for job in "${jobs[@]}"; do
        read -r crate features macos linux <<< "$job"
        args=(-p "$crate" -s --color never)
        [[ "$features" == - ]] || args+=(--features "$features")
        for t in "${targets[@]}"; do
            snapshot=$macos
            [[ "$t" == *linux* ]] && snapshot=$linux
            out="$dir/$crate-$t.txt"
            cargo +"$nightly" public-api "${args[@]}" --target "$t" > "$out" 2> "$dir/err"                 || { cat "$dir/err" >&2; exit 1; }
            if [[ "{{mode}}" == update && " ${written[*]-} " != *" $snapshot "* ]]; then
                cmp -s "$out" "$snapshot" || { cp "$out" "$snapshot"; echo "rewrote $snapshot ($t)"; }
                written+=("$snapshot")
            elif ! diff -u "$snapshot" "$out" > "$dir/diff"; then
                echo "the public API of $crate on $t differs from $snapshot:" >&2
                cat "$dir/diff" >&2
                status=1
            fi
        done
    done
    if [[ $status -ne 0 ]]; then echo "review the change; just api-update rewrites the snapshots" >&2; fi
    exit $status

# The README's quick start is the `quickstart` example's, verbatim.
readme:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: readme"
    example=$(sed -n '/quick start: begin/,/quick start: end/p' crates/procage/examples/quickstart.rs | sed '1d;$d' | sed 's/^    //')
    readme=$(sed -n '/<!-- quick start: begin -->/,/<!-- quick start: end -->/p' README.md | sed '1,2d;$d' | sed '$d')
    if [[ "$example" != "$readme" ]]; then
        diff <(echo "$example") <(echo "$readme") >&2 || true
        echo "the README's quick start differs from examples/quickstart.rs" >&2; exit 1
    fi

# The examples run (macOS; the Linux lanes run the quick start): the quick
# start in the crate's directory, the agent's tool call, the async stream and one scripted MCP
# exchange (`proxy_fetch` needs the network: `cargo run --example proxy_fetch`).
examples:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: examples"
    cd crates/procage
    out=$(cargo run -q --example quickstart); grep -qx 'Cargo.toml' <<< "$out"
    # A plain path is granted, the hard-deny path stays denied (never waived).
    out=$(cargo run -q --example agent_tool)
    grep -qx 'wrote: hello' <<< "$out"; grep -qx '.envrc written: false' <<< "$out"
    out=$(cargo run -q --features tokio --example tokio_stream); grep -qx 'caged' <<< "$out"
    out=$(printf '%s\n' \
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":["ls"]}}}' \
        | cargo run -q --example mcp_server)
    grep -q 'Cargo.toml' <<< "$out"

# The published tree never cites the local planning directories.
planning-paths:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: planning-paths"
    published=(crates bindings site Cargo.toml deny.toml README.md SECURITY.md CHANGELOG.md)
    [[ -d .github ]] && published+=(.github)
    if grep -rnIE --exclude-dir=target --exclude-dir=node_modules '(concepts|specs|\.specify)[/]' "${published[@]}"; then
        echo "planning paths cited in the published tree" >&2; exit 1
    fi

# The workflows hold least privilege, and the README's lane table names
# exactly the runners CI uses.
# The npm package's version is the crates' (the Python package reads it
# from the crate).
versions:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: versions"
    crate=$(cargo pkgid -p procage | sed 's/.*[#@]//')
    npm=$(sed -n 's/^  "version": "\(.*\)",$/\1/p' bindings/nodejs/package.json)
    test "$crate" = "$npm" || { echo "bindings/nodejs/package.json is $npm, the crates are $crate" >&2; exit 1; }

workflows:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: workflows"
    status=0
    fail() { echo "$1" >&2; status=1; }
    wf=(.github/workflows/*.yml)
    # Every action at a full commit SHA, with its version as a comment.
    if grep -nE '^\s*(- )?uses:' "${wf[@]}" | grep -vE 'uses: (\./|[^@ ]+@[0-9a-f]{40} # v[0-9])'; then
        fail "actions not pinned to a full SHA with a version comment"
    fi
    for f in "${wf[@]}"; do
        grep -qxE 'permissions:' "$f" && grep -A1 -xE 'permissions:' "$f" | grep -qxE '  contents: read' \
            || fail "$f: no top-level read-only token"
    done
    if grep -nE 'pull_request_target|workflow_run' "${wf[@]}"; then fail "pull-request code under a privileged trigger"; fi
    # Pull-request and commit text reach scripts through env only.
    if grep -nE '\$\{\{ *github\.(event\.|head_ref)' "${wf[@]}"; then fail "untrusted context in an expression"; fi
    if grep -nE 'actions/cache|cache:|continue-on-error' "${wf[@]}"; then fail "a cache or a lane allowed to fail"; fi
    # The test lanes: no widened token, no secrets.
    if grep -nE '^ +permissions:|secrets\.' .github/workflows/ci.yml | grep -vE '^[0-9]+: *#'; then fail "ci.yml widens the token or uses secrets"; fi
    # Goldens and snapshots are rewritten by hand, never by a workflow.
    if grep -n 'PROCAGE_BLESS' "${wf[@]}"; then fail "a workflow rewrites the error goldens"; fi
    grep -q 'cargo-public-api@{{api_tool}}' .github/workflows/ci.yml \
        || fail "ci.yml installs another cargo-public-api than the justfile's {{api_tool}}"
    ci=$(grep -oE '(runs-on|os): *[a-z][a-z0-9.-]+' .github/workflows/ci.yml | sed 's/.*: *//' | sort -u || true)
    readme=$(grep -oE '^\| `[a-z][a-z0-9.-]+` \|' README.md | tr -d '|` ' | sort -u || true)
    if [[ "$ci" != "$readme" ]]; then
        diff <(echo "$ci") <(echo "$readme") | sed 's/^</  only in ci.yml:/; s/^>/  only in README:/' | grep only >&2 || true
        fail "the README's lane table and ci.yml name different runners"
    fi
    exit $status

# The Homebrew formula renders from a release's checksums.txt (fake sums
# here), names every archive, and is refused when a checksum is missing.
formula:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: formula"
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    version=$(cargo pkgid -p procage | sed 's/.*[#@]//')
    i=0
    for archive in procage-darwin-aarch64 procage-linux-aarch64 procage-linux-x86_64; do
        i=$((i + 1))
        printf '%064d  %s.tar.gz\n' "$i" "$archive" >> "$dir/checksums.txt"
    done
    packaging/homebrew/formula.sh "$version" "$dir/checksums.txt" > "$dir/procage.rb"
    for archive in procage-darwin-aarch64 procage-linux-aarch64 procage-linux-x86_64; do
        grep -q "releases/download/v$version/$archive.tar.gz" "$dir/procage.rb" \
            || { echo "the formula does not name $archive" >&2; exit 1; }
    done
    if command -v ruby >/dev/null; then ruby -c "$dir/procage.rb" >/dev/null; fi
    sed -i.bak '/linux-x86_64/d' "$dir/checksums.txt"
    if packaging/homebrew/formula.sh "$version" "$dir/checksums.txt" >/dev/null 2>&1; then
        echo "formula.sh rendered without every checksum" >&2; exit 1
    fi

# The landing page and documentation (Zola): link check and build.
site:
    @echo "==> gate: site"
    cd site && zola check && zola build

# The macOS escape suite: one or more canaries per escape class, without and
# with violation reporting (run outside any other sandbox).
escape:
    @echo "==> gate: escape (macOS)"
    cargo test --locked -p procage --test escape_macos --test spelling_macos --test runtime_base
    PROCAGE_ESCAPE_VIOLATIONS=1 cargo test --locked -p procage --test escape_macos
    PROCAGE_ASYNC=1 cargo test --locked -p procage --features tokio,proxy --test escape_macos --test tokio --test proxy

# The README's quick start, verbatim, in a fresh workspace (a local disk:
# Docker Desktop's host mounts are not one Landlock can tell apart).
quickstart_linux := "cargo build -q --locked -p procage --example quickstart && ws=$(mktemp -d) && touch $ws/Cargo.toml && (cd $ws && /tmp/target/debug/examples/quickstart) | grep -qx Cargo.toml && echo \"quick start: ok\""

# Linux facts in a container under Docker's default seccomp profile (tier T2).
kf-linux tier="T2":
    @echo "==> gate: kf-linux ({{tier}})"
    docker run --rm --user 65534:65534 \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_KF_EXPECT_TIER={{tier}} \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        cargo test --locked -p procage-kernel-facts --test kernel_facts

# The run's memory limit in a delegated cgroup, on both tiers. Privileged only
# to set the delegation up; the tests run as an unprivileged user.
linux-cgroup *ARGS:
    @echo "==> gate: linux-cgroup"
    docker run --rm --privileged --cgroupns=private -e PROCAGE_EXPECT_TIER=T1 \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        .github/cgroup-lane.sh {{ARGS}}

# Linux facts with seccomp and AppArmor unconfined, so user namespaces work (tier T1).
kf-linux-t1 tier="T1":
    @echo "==> gate: kf-linux-t1 ({{tier}})"
    docker run --rm --user 65534:65534 \
        --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_KF_EXPECT_TIER={{tier}} \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        cargo test --locked -p procage-kernel-facts --test kernel_facts

kernels := "v5.15=1 v6.6=3 v6.8=4 v6.12=6 v7.0=8 v7.1=9 v7.2=10 v7.3.1=11"

# The Linux suites on real mainline kernels, each booted in a virtme-ng
# guest (QEMU without KVM inside the container: slow, but the same kernel).
# `just kernel v7.1=9` runs one; the default is the whole matrix.
kernel +kernels=kernels:
    @echo "==> gate: kernel ({{kernels}})"
    docker run --rm -v "$PWD":/src:ro -w /src {{rust_image}} sh -c '\
        set -e; apt-get update -qq >/dev/null; \
        apt-get install -y -qq qemu-system-arm qemu-system-x86 python3-venv busybox-static udev kmod file zstd iproute2 >/dev/null; \
        python3 -m venv /opt/vng && /opt/vng/bin/pip install -q virtme-ng==1.42; \
        [ "$(uname -m)" = x86_64 ] || rm -f /opt/vng/lib/python3*/site-packages/virtme/guest/bin/virtme-ng-init; \
        useradd -m -u 1000 -s /bin/sh lane; mkdir -p /work && chown lane /work; \
        export PATH=/opt/vng/bin:$PATH CARGO_TARGET_DIR=/work/target PROCAGE_LANE_USER=lane; \
        .github/kernel-lane.sh {{kernels}}'

# The Linux backend's tests in a container under Docker's default seccomp profile (tier T2).
# That profile refuses pidfd_getfd without CAP_SYS_PTRACE: a supervised network is a gap here.
linux tier="T2":
    @echo "==> gate: linux ({{tier}})"
    docker run --rm --user 65534:65534 \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_EXPECT_TIER={{tier}} -e PROCAGE_EXPECT_NET_SUPERVISOR=0 \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'cargo test --locked -p procage --lib --test spawn_linux --test runtime_base --test syscall_allowlist --test escape_linux --test unsafe_confined --test portable --test output --test exec --test receipts --test audit --test oracle --test pty && PROCAGE_ESCAPE_VIOLATIONS=1 cargo test --locked -p procage --test escape_linux && PROCAGE_ASYNC=1 cargo test --locked -p procage --features tokio,proxy --test escape_linux --test tokio --test proxy && cargo test --locked -p procage --features cli --bin procage --test cli --test cli_run --test cli_schema && {{quickstart_linux}}'

# The supervised network (loopback, and proxy-only on T2) in a container under Docker's
# default seccomp profile with CAP_SYS_PTRACE, which lets that profile allow pidfd_getfd.
linux-egress tier="T2":
    @echo "==> gate: linux-egress ({{tier}})"
    docker run --rm --user 65534:65534 --cap-add SYS_PTRACE \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_EXPECT_TIER={{tier}} -e PROCAGE_EXPECT_NET_SUPERVISOR=1 \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'cargo test --locked -p procage --lib --test spawn_linux --test runtime_base --test syscall_allowlist --test escape_linux --test receipts && PROCAGE_ESCAPE_VIOLATIONS=1 cargo test --locked -p procage --test escape_linux && PROCAGE_ASYNC=1 cargo test --locked -p procage --features tokio,proxy --test escape_linux --test proxy'

# Transparent egress on tier T1 where the kernel offers no IPv6: the run
# keeps to IPv4.
linux-no-ipv6:
    @echo "==> gate: linux-no-ipv6"
    docker run --rm --user 65534:65534 --pid=host \
        --security-opt seccomp="$PWD/crates/procage/tests/seccomp/no-ipv6.json" --security-opt apparmor=unconfined \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_EXPECT_TIER=T1 -e PROCAGE_EXPECT_IPV6=0 \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'cargo test --locked -p procage --features tokio,proxy --test proxy'

# Run ending where the seccomp profile refuses process file descriptors:
# the probe says so and runs end by pid.
linux-no-pidfd:
    @echo "==> gate: linux-no-pidfd"
    docker run --rm --user 65534:65534 \
        --security-opt seccomp="$PWD/crates/procage/tests/seccomp/no-pidfd.json" \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_EXPECT_PIDFD_ERRNO=1 \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'cargo test --locked -p procage --lib --test spawn_linux --test runtime_base --test syscall_allowlist --test escape_linux'

# The Python wheel, built as the release builds it, and its tests (macOS host).
python:
    @echo "==> gate: python"
    bindings/python/wheel.sh all

# The Python wheels on Linux in a container: built as root (the image lacks
# venv), tested as an unprivileged user on 3.11, 3.15 and 3.15t (installed
# with a pinned uv, as CI's setup-python would); tier T1 or T2 as for `linux`.
python-linux tier="T1":
    @echo "==> gate: python-linux ({{tier}})"
    docker run --rm \
        {{ if tier == "T1" { "--pid=host --security-opt seccomp=unconfined --security-opt apparmor=unconfined" } else { "" } }} \
        -e CARGO_TARGET_DIR=/tmp/target -e PROCAGE_EXPECT_TIER={{tier}} \
        -e UV_PYTHON_INSTALL_DIR=/opt/python -e UV_PYTHON_DOWNLOADS=manual \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'apt-get -qq update >/dev/null && apt-get -qq install -y python3-venv >/dev/null \
            && python3 -m venv /opt/uv && /opt/uv/bin/pip install -q uv==0.14.0 && export PATH="/opt/uv/bin:$PATH" \
            && uv python install -q 3.11 3.15 3.15t && chmod -R a+rX /opt/python \
            && bindings/python/wheel.sh build /tmp/wheels && chmod -R a+rX /tmp/wheels \
            && setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp PATH="$PATH" bindings/python/wheel.sh test /tmp/wheels'

# The npm package, built and packed as the release does, and its tests from
# the packed tarball (macOS host).
node:
    @echo "==> gate: node"
    bindings/nodejs/build.sh all

# The npm package on Linux: the addon built in the Rust image (as root: it
# lacks venv), then packed and tested in the Node image as an unprivileged
# user, on Node {{node}}; tier T1 or T2 as for `linux`.
node-linux tier="T1" node="22":
    @echo "==> gate: node-linux ({{tier}}, Node {{node}})"
    rm -rf target/node-linux && mkdir -p target/node-linux
    docker run --rm -e CARGO_TARGET_DIR=/tmp/target \
        -v "$PWD":/src:ro -v "$PWD/target/node-linux":/out -w /src {{rust_image}} \
        sh -c 'apt-get -qq update >/dev/null && apt-get -qq install -y python3-venv >/dev/null \
            && bindings/nodejs/build.sh build /out && chmod -R a+rX /out'
    docker run --rm --user 65534:65534 \
        {{ if tier == "T1" { "--pid=host --security-opt seccomp=unconfined --security-opt apparmor=unconfined" } else { "" } }} \
        -e HOME=/tmp -e PROCAGE_EXPECT_TIER={{tier}} \
        -v "$PWD":/src:ro -v "$PWD/target/node-linux":/out:ro node:{{node}} \
        sh -c 'cp -R /src/bindings/nodejs /tmp/pkg && rm -f /tmp/pkg/*.node && cp /out/*.node /tmp/pkg/ \
            && /tmp/pkg/build.sh pack /tmp/tgz && /tmp/pkg/build.sh test /tmp/tgz/procage-*.tgz'

# The Linux backend's tests with seccomp and AppArmor unconfined, so user namespaces work (tier T1).
# With the host's pids, as on a real host: a test that takes a namespace's pid
# for a host pid then finds another process instead of none.
linux-t1 tier="T1":
    @echo "==> gate: linux-t1 ({{tier}})"
    docker run --rm --user 65534:65534 \
        --pid=host --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
        -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
        -e PROCAGE_EXPECT_TIER={{tier}} \
        -v "$PWD":/src:ro -w /src {{rust_image}} \
        sh -c 'cargo test --locked -p procage --lib --test spawn_linux --test runtime_base --test syscall_allowlist --test escape_linux --test unsafe_confined --test portable --test output --test exec --test receipts --test audit --test oracle --test pty && PROCAGE_ESCAPE_VIOLATIONS=1 cargo test --locked -p procage --test escape_linux && PROCAGE_ASYNC=1 cargo test --locked -p procage --features tokio,proxy --test escape_linux --test tokio --test proxy && cargo test --locked -p procage --features cli --bin procage --test cli --test cli_run --test cli_schema && {{quickstart_linux}}'
