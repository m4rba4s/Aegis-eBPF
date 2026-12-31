#!/usr/bin/env bash
set -euo pipefail

# T00 Real-Bytecode Acceptance Matrix Runner (Section 5)
# Run ONLY as root inside a disposable VM (Rule 3.3).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "kernel: $(uname -r)"
echo "commit: $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run-t00-matrix.sh requires root (CAP_BPF) inside a disposable VM." >&2
  echo "Refusing to invoke BPF_PROG_TEST_RUN without root privileges." >&2
  exit 1
fi

if [[ -n "${SUDO_USER:-}" ]]; then
  SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  SUDO_GROUP="$(id -gn "$SUDO_USER")"
  USER_CARGO_HOME="${SUDO_HOME}/.cargo"
  USER_RUSTUP_HOME="${SUDO_HOME}/.rustup"
  USER_PATH="${USER_CARGO_HOME}/bin:${PATH}"

  if [[ -d "$ROOT_DIR/target" ]]; then
    echo "==> Restoring ownership of any root-owned files in target/ to ${SUDO_USER}:${SUDO_GROUP}"
    find "$ROOT_DIR/target" -user root -exec chown "${SUDO_USER}:${SUDO_GROUP}" {} + 2>/dev/null || true
  fi

  echo "==> Building eBPF bytecode (release) as ${SUDO_USER}"
  sudo -u "$SUDO_USER" env \
    PATH="$USER_PATH" \
    CARGO_HOME="$USER_CARGO_HOME" \
    RUSTUP_HOME="$USER_RUSTUP_HOME" \
    cargo run -p xtask -- build-all --profile release

  echo "==> Building bpf_matrix test binary as ${SUDO_USER}"
  MATRIX_BIN="$(
    sudo -u "$SUDO_USER" env \
      PATH="$USER_PATH" \
      CARGO_HOME="$USER_CARGO_HOME" \
      RUSTUP_HOME="$USER_RUSTUP_HOME" \
      cargo test -p aegis-cli --test bpf_matrix --no-run --message-format=json \
    | python3 -c '
import json, sys
exe = None
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("target", {}).get("name") == "bpf_matrix"
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    sys.exit("ERROR: could not locate compiled bpf_matrix binary")
print(exe)
'
  )"

  echo "==> Running Section 5 acceptance matrix via BPF_PROG_TEST_RUN (${MATRIX_BIN})"
  "$MATRIX_BIN" --ignored --nocapture --test-threads=1
else
  if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi

  echo "==> Building eBPF bytecode (release)"
  cargo run -p xtask -- build-all --profile release

  echo "==> Running Section 5 acceptance matrix via BPF_PROG_TEST_RUN"
  cargo test -p aegis-cli --test bpf_matrix -- --ignored --nocapture --test-threads=1
fi
