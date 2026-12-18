#!/bin/sh
# The Python wheels as the release builds them, and their tests.
#
#   wheel.sh build OUT   builds both wheels into OUT: the stable-ABI wheel
#                        for CPython 3.11 and later (`abi3`) and the one for
#                        free-threaded CPython 3.15 and later (`abi3t`)
#                        (Linux: manylinux_2_28 with zig; macOS: arm64)
#   wheel.sh test DIR    installs the wheel pip selects from DIR into a fresh
#                        virtual environment of each interpreter and runs the
#                        tests and the example
#   wheel.sh all         both, in a temporary directory
#
# Interpreters: PROCAGE_PYTHONS (default "3.11 3.15 3.15t") for the tests;
# the builds use 3.11 and 3.15t. Each is found as python<version> on PATH,
# else through `uv python find`; a missing one fails. Build tools come from
# pinned PyPI versions in a virtual environment of their own.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
MATURIN="maturin==1.16.0"
ZIG="ziglang==0.17.0"
PYTHONS=${PROCAGE_PYTHONS:-"3.11 3.15 3.15t"}

# The interpreter of `version` (3.15t: the free-threaded build).
python_of() {
    if command -v "python$1" >/dev/null 2>&1; then
        command -v "python$1"
    elif command -v uv >/dev/null 2>&1 && uv python find "$1" 2>/dev/null; then
        :
    else
        echo "no Python $1 on this host (python$1 or uv python find $1)" >&2
        exit 1
    fi
}

build() {
    out=$1
    tools=$(mktemp -d)
    python3 -m venv "$tools"
    if [ "$(uname)" = Linux ]; then
        "$tools/bin/pip" install -q "$MATURIN" "$ZIG"
        set -- --zig --compatibility manylinux_2_28
    else
        "$tools/bin/pip" install -q "$MATURIN"
        set --
    fi
    # Each stable ABI is its own build (maturin selects one per build).
    for version in 3.11 3.15t; do
        interpreter=$(python_of "$version")
        # maturin looks for zig through the tools' Python on PATH.
        (cd "$here" && PATH="$tools/bin:$PATH" maturin build --release --strip \
            --interpreter "$interpreter" --out "$out" "$@")
    done
    contents "$out"
}

# Each wheel holds exactly the package's sources, its stub and marker, one
# native module and the metadata; anything else (bytecode, a stray build)
# fails the build. Both wheels must be there.
contents() {
    python3 - "$1" <<'PY'
import re, sys, zipfile, pathlib
wheels = sorted(pathlib.Path(sys.argv[1]).glob("procage-*.whl"))
tags = {("abi3t" if ".abi3t-" in w.name else "abi3") for w in wheels}
if tags != {"abi3", "abi3t"}:
    sys.exit(f"want an abi3 and an abi3t wheel, got {[w.name for w in wheels]}")
for wheel in wheels:
    names = zipfile.ZipFile(wheel).namelist()
    package = sorted(n for n in names if not n.startswith("procage-"))
    modules = [n for n in package if re.fullmatch(r"procage/_native\.abi3t?(-[a-z0-9_-]+)?\.so", n)]
    rest = [n for n in package if n not in modules]
    if len(modules) != 1 or rest != ["procage/__init__.py", "procage/_native.pyi", "procage/py.typed"]:
        sys.exit(f"{wheel.name}: unexpected contents {package}")
    print(f"{wheel.name}: {', '.join(package)}")
PY
}

check() {
    wheels=$1
    for version in $PYTHONS; do
        interpreter=$(python_of "$version")
        env=$(mktemp -d)
        "$interpreter" -m venv "$env"
        "$env/bin/pip" install -q --no-index --find-links "$wheels" procage
        echo "==> Python $version: $("$env/bin/python" -c 'import sys; print(sys.version)')"
        (cd "$here" && "$env/bin/python" -m unittest discover -s tests -v)
    done
}

case "${1:-all}" in
    build) build "$2" ;;
    test) check "$2" ;;
    all)
        out=$(mktemp -d)
        build "$out"
        check "$out"
        ;;
    *) echo "usage: wheel.sh build OUT | test DIR | all" >&2; exit 2 ;;
esac
