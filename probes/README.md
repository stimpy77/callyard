# Empirical Qualification Probes (`M1`+)

Reproducible live probe scripts that verify risky harness, sandbox, host, and OS assumptions before production code depends on them — and re-verify them every 2–3 months or as harnesses upgrade or new harnesses are onboarded.

See [`docs/PROBE_PLAYBOOK.md`](../docs/PROBE_PLAYBOOK.md) for the full probe methodology, re-qualification cadence, and the 5-step **Onboarding a New Harness** checklist.

## Available Suites

- **`probes/m1a/`** — Go/no-go core qualification probes (`01-sandbox-transports.py`, `02-delivery-routes.py`, `03-operator-auth.py`, `04-session-auth.py`) → `docs/evidence/M1a/` & `ADR-0005`..`ADR-0008`.
- **`probes/m1b/`** — Remaining lifecycle, Focus alert, and TS harness smoke probes (`M1b`) → `docs/evidence/M1b/` & `ADR-0009`..`ADR-0011`.
