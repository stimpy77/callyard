# Out-of-Workspace Thin Adapters

Platform- and harness-specific thin adapters that pair with the single `callyard` Rust binary:

- `swift-notifier/` (`M4`, probed in `M1`) — tiny macOS Swift app (`CallyardNotifier.app`) using `UNUserNotificationCenter` (`timeSensitive` + `Sosumi` + click-to-focus + OOB confirmation actions).
- `agy-plugin/` (`M5`) — Antigravity CLI plugin (`hooks.json`, `skills/callyard/SKILL.md`, `sidecars/callyard-bridge/sidecar.json`).
- `pi-extension/` (`M5`) — thin TypeScript extension for `pi`.
- `omp-extension/` (`M5`) — thin TypeScript extension for `omp`.
- `opencode-plugin/` (`M5`) — thin TypeScript plugin for `opencode`.
