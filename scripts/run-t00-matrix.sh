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

echo "==> Building eBPF bytecode (release)"
cargo run -p xtask -- build-all --profile release

echo "==> Running Section 5 acceptance matrix via BPF_PROG_TEST_RUN"
cargo test -p aegis-cli --test bpf_matrix -- --ignored --nocapture --test-threads=1
