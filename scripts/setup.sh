#!/usr/bin/env bash
# RECAP-AODV: one-command setup.
# Installs the packages, makes the shared key, builds, runs the five scenarios,
# then prints exactly what to type next.
#
# Run it from the project root (the folder with CMakeLists.txt):
#     ./scripts/setup.sh
#
# Advanced / shared machines (you can ignore these):
#     RECAP_SETUP_SKIP_APT=1   do not install packages, only build and test
#     RECAP_CMAKE_ARGS="..."   extra flags passed to cmake when configuring

set -euo pipefail

PKGS="build-essential cmake libssl-dev openssl python3"

step() { printf '\n==> %s\n' "$1"; }
note() { printf '    %s\n' "$1"; }
die()  { printf '\n!! %s\n\n' "$1" >&2; exit 1; }

# --------------------------------------------------------------------------
# Step 0: are we in the right folder?
# --------------------------------------------------------------------------
if [[ ! -f CMakeLists.txt || ! -d src || ! -d config ]]; then
    die "I need to run from the project root, the folder that contains CMakeLists.txt, src/ and config/.
   Go there first, for example:   cd recap-aodv
   then run:                      ./scripts/setup.sh"
fi
ROOT="$(pwd)"
printf 'RECAP-AODV setup\n'
printf 'Project folder: %s\n' "$ROOT"
if command -v git >/dev/null 2>&1 && [[ -d .git ]]; then
    printf 'Version: %s\n' "$(git log -1 --format='%h %s' 2>/dev/null || echo 'unknown')"
fi

# --------------------------------------------------------------------------
# Step 1: packages
# --------------------------------------------------------------------------
step "Step 1 of 5: the packages we need"
note "build-essential, cmake, libssl-dev, openssl, python3"

missing=""
for p in $PKGS; do
    if ! dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed"; then
        missing="$missing $p"
    fi
done

if [[ -n "${RECAP_SETUP_SKIP_APT:-}" ]]; then
    note "Skipped on purpose (RECAP_SETUP_SKIP_APT is set)."
elif [[ -z "$missing" ]]; then
    note "All five are already installed, nothing to do."
elif ! command -v apt-get >/dev/null 2>&1; then
    note "This system has no apt-get, so I cannot install them myself."
    note "Install the equivalents by hand, then run me again."
else
    note "Missing:$missing"
    SUDO=""
    if [[ "$(id -u)" -ne 0 ]]; then
        if command -v sudo >/dev/null 2>&1; then
            SUDO="sudo"
        else
            note "I am not root and there is no sudo here, so I cannot install them."
            note "Someone with admin rights can run:  apt-get install -y$missing"
            note "Carrying on; the build below will say if something is really missing."
        fi
    fi
    if [[ -z "$SUDO" && "$(id -u)" -ne 0 ]]; then
        : # already explained above
    else
        note "Installing now. This can take a few minutes and may ask for your password."
        if ! $SUDO apt-get update; then
            note "apt-get update did not finish, trying the install anyway."
        fi
        if ! $SUDO apt-get install -y $missing; then
            note "The install did not finish. If the build below fails, ask for help with:"
            note "${SUDO:+$SUDO }apt-get install -y$missing"
        fi
    fi
fi

# --------------------------------------------------------------------------
# Step 2: the shared HMAC key
# --------------------------------------------------------------------------
step "Step 2 of 5: the shared key"
mkdir -p secrets state logs results
if [[ -f secrets/hmac.key ]]; then
    note "secrets/hmac.key already exists, leaving it as it is."
else
    command -v openssl >/dev/null 2>&1 || die "openssl is not installed, so I cannot make the key.
   Install it with:  sudo apt install -y openssl
   then run me again."
    openssl rand 32 > secrets/hmac.key
    chmod 600 secrets/hmac.key
    note "Created secrets/hmac.key (32 random bytes, only you can read it)."
    note "It never goes into Git."
fi

# --------------------------------------------------------------------------
# Step 3: configure and build
# --------------------------------------------------------------------------
step "Step 3 of 5: build (about a minute)"
command -v cmake >/dev/null 2>&1 || die "cmake is not installed.
   Install it with:  sudo apt install -y cmake build-essential
   then run me again."

JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"

if ! cmake -S . -B build -DCMAKE_BUILD_TYPE=Release ${RECAP_CMAKE_ARGS:-} > build-configure.log 2>&1; then
    note "The configure step failed. Last lines of build-configure.log:"
    tail -n 15 build-configure.log | sed 's/^/    /'
    die "The most common cause is the OpenSSL development files.
   Fix it with:  sudo apt install -y libssl-dev
   then run me again. The full log is in build-configure.log"
fi
note "Configured."

if ! cmake --build build -j"$JOBS" > build-make.log 2>&1; then
    note "The build failed. Last lines of build-make.log:"
    tail -n 15 build-make.log | sed 's/^/    /'
    die "The full log is in build-make.log. Send it to whoever helps you with the project."
fi
WARNINGS="$(grep -c -i 'warning' build-make.log || true)"
note "Built ./build/recap_node and ./build/recap_test (compiler warnings: $WARNINGS)."

# --------------------------------------------------------------------------
# Step 4: the five scenarios
# --------------------------------------------------------------------------
step "Step 4 of 5: the five scenarios of the contract (about 20 seconds)"
if [[ ! -x ./build/recap_test ]]; then
    die "./build/recap_test is missing, so the build did not really finish. See build-make.log."
fi

if ./build/recap_test all > recap_test_output.log 2>&1; then
    RESULT_OK=1
else
    RESULT_OK=0
fi

grep -E '^(PASS|FAIL)|الخلاصة' recap_test_output.log | sed 's/^/    /' || {
    note "I could not read the result lines; the last lines of recap_test_output.log are:"
    tail -n 20 recap_test_output.log | sed 's/^/    /'
}

if [[ "$RESULT_OK" -ne 1 ]]; then
    die "Some scenarios failed. The details are in results/ and in recap_test_output.log.
   The numbers move a little from run to run, but a failing line always starts with FAIL."
fi

# --------------------------------------------------------------------------
# Step 5: what to type next
# --------------------------------------------------------------------------
step "Step 5 of 5: what to do next"
cat <<'TXT'
    Everything is built and the five scenarios passed.

    1) To watch the network live, in this window:

           python3 ui/visualiser.py

       Then open this address in your browser:   http://127.0.0.1:8765
       Leave that window running. Ctrl+C stops it.

    2) To start the five nodes, open a SECOND terminal in this same folder and run:

           ./scripts/run_all.sh

       Node A starts sending its 50 test packets. Ctrl+C in that window stops all five.

    3) Every run writes its logs and numbers into results/ .
       The full description is in README.txt .
TXT
printf '\n==> Setup finished.\n\n'
