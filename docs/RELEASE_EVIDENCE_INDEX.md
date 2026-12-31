# Release Evidence Index

Evidence is valid only when the raw artifact is retrievable and tied to the
exact commit under assessment.

| claim | commit | command | artifact | result | environment |
|---|---|---|---|---|---|
| `4.3.0` non-privileged gate, verification, fuzz & deployment smokes | `028868f` (`4.3.0`) | `./scripts/release-gates.sh nonpriv`, `cargo test --manifest-path verification/Cargo.toml`, `cargo check` (both fuzz crates), `systemd-analyze verify`, `deployment-contract.sh`, `installer-sandbox-smoke.sh`, `deploy-sandbox-smoke.sh` | `docs/release/v4.3.0/nonpriv-fedora-7.3.11.log` | pass_archived | Fedora 45 (`7.3.11-300.fc45.x86_64`) |
| `4.3.0` real-bytecode acceptance matrix (27/27) | `028868f` (`4.3.0`) | `bpf_matrix --ignored --nocapture --test-threads=1` (via `guest-validate.sh`) | `docs/release/v4.3.0/ubuntu2204-5.15/t00-matrix.log` | pass_archived | Disposable KVM VM: Ubuntu 22.04.5 LTS (`5.15.0-208-generic`) |
| `4.3.0` privileged load/attach/replay (23/23) & packet validation | `028868f` (`4.3.0`) | `privileged_lab` (`scripts/release-gates.sh`), `packet-replay-lab.py --validate-packets`, `evidence-only` | `docs/release/v4.3.0/ubuntu2204-5.15/privileged-lab/`, `validate-packets.log`, `evidence-only.log` | pass_archived (`cleanup_verified: true`) | Disposable KVM VM: Ubuntu 22.04.5 LTS (`5.15.0-208-generic`) |
| `4.3.0` live `install.sh` + `systemd` (`User=aegis`) lifecycle | `028868f` (`4.3.0`) | `install.sh --install-only`, `systemctl start/restart/stop aegis@aegis-sys0`, thread check, `status`, `/health`, `install.sh --uninstall` | `docs/release/v4.3.0/ubuntu2204-5.15/systemd-smoke.log` | pass_archived | Disposable KVM VM: Ubuntu 22.04.5 LTS (`5.15.0-208-generic`) |
| `4.3.0` real-bytecode acceptance matrix (27/27) | `028868f` (`4.3.0`) | `bpf_matrix --ignored --nocapture --test-threads=1` (via `guest-validate.sh`) | `docs/release/v4.3.0/debian12-6.1/t00-matrix.log` | pass_archived | Disposable KVM VM: Debian 12 bookworm (`6.1.0-60-amd64`) |
| `4.3.0` privileged load/attach/replay (23/23) & packet validation | `028868f` (`4.3.0`) | `privileged_lab` (`scripts/release-gates.sh`), `packet-replay-lab.py --validate-packets`, `evidence-only` | `docs/release/v4.3.0/debian12-6.1/privileged-lab/`, `validate-packets.log`, `evidence-only.log` | pass_archived (`cleanup_verified: true`) | Disposable KVM VM: Debian 12 bookworm (`6.1.0-60-amd64`) |
| `4.3.0` live `install.sh` + `systemd` (`User=aegis`) lifecycle | `028868f` (`4.3.0`) | `install.sh --install-only`, `systemctl start/restart/stop aegis@aegis-sys0`, thread check, `status`, `/health`, `install.sh --uninstall` | `docs/release/v4.3.0/debian12-6.1/systemd-smoke.log` | pass_archived | Disposable KVM VM: Debian 12 bookworm (`6.1.0-60-amd64`) |
| `4.3.0` bounded stress replay | `028868f` (`4.3.0`) | `AEGIS_STRESS_ITERATIONS=25 ./scripts/release-gates.sh stress-lab` | `stress-summary.log`, `resource-preflight.log`, replay logs | not_run | disposable VM plus host headroom required |
| v4.2.0 privileged replay | claimed for `8b2184d` | `./scripts/release-gates.sh privileged-lab` | archive hash recorded, raw archive unavailable | historical_unverified | claimed disposable VM |
| v4.2.0 stress replay | claimed for `8b2184d` | `AEGIS_STRESS_ITERATIONS=25 ./scripts/release-gates.sh stress-lab` | archive hash recorded, raw archive unavailable | historical_unverified | claimed disposable VM |
| June 12 host freeze cause | local incident only | journal, sysstat, and PCP archive inspection | `docs/release/2026-06-12-host-freeze-postmortem.md` | host resource exhaustion verified; Aegis causation unknown | Fedora workstation hosting a VM |

All non-privileged checks (including `cargo audit -D warnings` across all 6 lockfiles and `cargo deny check`), the 27-test real-bytecode acceptance matrix, the 23-case privileged packet replay lab (`cleanup_verified: true`), and live `install.sh` + `systemd` (`User=aegis`) lifecycle validation passed on exact release commit `028868f2f1aa7760902f2471fc4cd6d800574b95` across two LTS kernels (`5.15.0-208-generic` and `6.1.0-60-amd64`). Checksums for all archived raw logs live in `docs/release/v4.3.0/SHA256SUMS`.

The bounded 25-iteration stress replay (`stress-lab`) remains `not_run`; do not publish stress-tested or throughput claims until it is executed and archived.
