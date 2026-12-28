# Milestone M6 — Live Lifecycle Qualification Report

- **Run ID:** `m6-1798456543-7577`
- **Timestamp (UTC):** `2026-12-28T11:15:43Z`
- **Callyard Version:** `callyard 0.1.0-dev`
- **Codex CLI Version:** `codex-cli 0.180.0`
- **Binary SHA-256 (`target/release/callyard`):** `3bee7ff4565b6f0625938fc2c2b3e55a5c2ed35fbf5af85f744f1ccac20acde4`
- **Installer SHA-256 (`crates/callyard-cli/src/full_install.rs`):** `f0fc020755a6d99a5f569e8074b5982bda1579afdd4c45ce08af2ffce6f9e427`
- **Doctor SHA-256 (`crates/callyard-cli/src/doctor.rs`):** `c970b1b7cf751343d98c98d6265e43216ceb3e78f2beebcc4451010afa61d727`
- **Self-Check SHA-256 (`crates/callyard-daemon/src/selfcheck.rs`):** `a4f3200821e51c49e317bb029e31e12af9effb86c92a051e7f47acf747ecb0c1`
- **Telemetry SHA-256 (`crates/callyard-telemetry/src/lib.rs`):** `6e4717038c3c1ff53f373b0fa14b526d09822359163d10c0bb7a8d830fd1b3d7`
- **Probe Script SHA-256 (`probes/m6/live-packaging-doctor-otel.py`):** `a1fe6688416d6c3fc885d9895bd315a7b205455ca87b298c18cbb18eecffcb2c`
- **Overall Result:** `PASS`

## Case 1: `m6-live-install-doctor-selfcheck-uninstall`

| Observation | Result |
|---|---|
| `install_succeeded` | `True` |
| `install_manifest_created` | `True` |
| `launchd_plist_created` | `True` |
| `cyrd_symlink_works_offline` | `True` |
| `doctor_live_ok` | `True` |
| `doctor_isolation_labels_present` | `True` |
| `auto_self_check_detects_broken_and_alerts` | `True` |
| `uninstall_oob_confirmed_in_standard` | `True` |
| `uninstall_succeeded` | `True` |
| `user_edited_hook_preserved` | `True` |
| `user_db_preserved_on_uninstall` | `True` |
| `zero_stray_callyard_artifacts` | `True` |
| `operator_configs_unchanged` | `True` |

## Case 2: `m6-live-upgrades-n-minus-1-retention-purge-otel`

| Observation | Result |
|---|---|
| `interrupted_migration_zero_loss` | `True` |
| `n_minus_1_binary_compat_verified` | `True` |
| `otel_default_off_and_oob_gated` | `True` |
| `otel_synthetic_secrets_stripped` | `True` |
| `daemon_zero_tcp_listening_ports` | `True` |
| `retention_and_purge_preserve_tombstones` | `True` |
| `operator_configs_unchanged` | `True` |

## Raw `lsof -Pan -p <daemon_pid> -iTCP -sTCP:LISTEN` Output (With Outbound OTel Active)

```text
(empty — 0 LISTEN sockets)
```

## Redacted Execution Log

```text
[case1] install rc=0 claude_hooks=8 all_7_harnesses=True
[case1] cyrd --doc rc=0 bytes=1255
[case1] zero-turn codex RegisterSession (pid=7788, cli=codex-cli 0.180.0) rc=0 bg_resolved_ver={'harness_version': '0.180.0'}
[case1] doctor --live pre=not_yet_tested post=ok codex_iso='no OS isolation boundary (best-effort human-intent gating) (sandbox=danger-full-access, perm=default)' msgs=0
[case1] auto self-check bump_rc=0 claude=broken alerts=1 msgs=0
[case1] uninstall ok=True edited_preserved=True db_preserved=True zero_stray=True
[case2] true V5 interrupted migration abort_rollback=True ver=6 location_rev=True states={'dlv-k6s': 'stored', 'dlv-k6c': 'stored', 'dlv-k6a': 'unknown', 'dlv-k6u': 'unknown', 'dlv-k61': 'accepted', 'dlv-k62': 'accepted'}
[case2] N-1 binary (milestone/m5.5) list_rc=0 cfg_rc=0 write_desc_rc=0 db_desc=[{'description': 'verified-write-from-n-minus-1-m55'}]
[case2] otel payloads=5 spans=['callyard.telemetry.configured', 'callyard.member.describe', 'callyard.message.send', 'callyard.rpc.error', 'callyard.rpc.error'] secrets_stripped=True zero_tcp_listen=True
[case2] purge bodies=4 undelivered_kept=2 notes=1 logs=1 tombstones=4 gone_rem=0
```
