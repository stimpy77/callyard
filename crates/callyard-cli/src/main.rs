//! Single binary entrypoint for Callyard (`callyard`, symlinked as `cyrd` on install).

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use callyard_protocol::{GuardrailMode, list_doc_topics, parse_short_id, render_doc};
use clap::{Parser, Subcommand};

fn parse_doc_topic(raw: &str) -> Result<String, String> {
    if render_doc(Some(raw)).is_some() {
        return Ok(raw.to_string());
    }
    let keys: Vec<&str> = list_doc_topics().iter().map(|t| t.key).collect();
    Err(format!(
        "unknown --doc topic `{raw}`. Available topics: {}",
        keys.join(", ")
    ))
}

#[derive(Debug, Parser)]
#[command(
    name = "callyard",
    version,
    about = "Callyard — local message runtime for cross-harness agent sessions",
    arg_required_else_help = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Print embedded protocol documentation (works offline and inside sandboxes).
    /// Pass an optional topic such as `type:2`, `brb`, `events`, `alerts`, or `security`.
    #[arg(
        long = "doc",
        value_name = "TOPIC",
        num_args = 0..=1,
        default_missing_value = "overview",
        value_parser = parse_doc_topic
    )]
    doc: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// List current broker configuration values.
    List,
    /// Read a single configuration key (`guardrails` or `retention-days`).
    Get {
        #[arg(value_parser = ["guardrails", "retention-days"])]
        key: String,
    },
    /// Update a configuration setting (operator-gated).
    Set {
        #[command(subcommand)]
        setting: ConfigSetting,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigSetting {
    /// Set operator guardrail mode (`standard`, `relaxed`, or `yolo`).
    Guardrails { mode: GuardrailMode },
    /// Set plaintext history retention window in days (default: 30).
    #[command(name = "retention-days")]
    RetentionDays {
        #[arg(value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: u32,
    },
}

fn parse_brb_status_selector(raw: &str) -> Result<String, String> {
    if raw == "active" {
        return Ok("active".to_string());
    }
    parse_short_id(raw).map_err(|e| e.to_string())
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the per-user background broker daemon (Milestone M2a).
    Daemon {
        /// Request process-only local `yolo` guardrails mode on cold start (requires operator
        /// authorization; falls back to `standard` if invoked by an agent or detached process).
        #[arg(long = "dangerously-skip-guardrails")]
        dangerously_skip_guardrails: bool,
    },
    /// View or modify broker configuration (`guardrails`, `retention-days`) (Milestone M2a).
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Join a session to the yard under a unique name (Milestone M2a).
    #[command(visible_alias = "iam")]
    Joinas {
        name: Option<String>,
        /// Target a specific unjoined session ID when invoked from an outside operator terminal.
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        reclaim: bool,
        #[arg(last = true, allow_hyphen_values = true)]
        description: Vec<String>,
    },
    /// Leave the yard and end subscriptions (Milestone M2a).
    #[command(visible_alias = "cya")]
    Leave {
        /// Target a specific member (e.g. `@name`) from an outside operator terminal.
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Rename a joined member (Milestone M2b).
    Rename {
        new_name: String,
        /// Target a specific member (e.g. `@name`) from an outside operator terminal.
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Update a member's description (Milestone M2b).
    Describe {
        /// Target a specific member (e.g. `@name`) from an outside operator terminal.
        #[arg(long = "for")]
        for_member: Option<String>,
        #[arg(required = true)]
        description: Vec<String>,
    },
    /// List every member in the yard (Milestone M2a).
    #[command(visible_aliases = ["who", "ls"])]
    List,
    /// Search members by name or description with wildcards (Milestone M2b).
    #[command(visible_alias = "whois")]
    Find { term: String },
    /// Send a message to one or more `@members` or `@all` (Milestone M2a/M2b).
    Send {
        /// Message type: 1 (FYI), 2 (request), or 3 (reply). Types 4-6 are broker-only.
        #[arg(
            long = "type",
            default_value_t = 1,
            value_parser = clap::value_parser!(u8).range(1..=3)
        )]
        msg_type: u8,
        #[arg(required = true)]
        args: Vec<String>,
    },
    /// Reply to a message, event, or `brb` notice by bare ID (e.g. `k7q`; quoted `"#k7q"` also accepted) (Milestone M2a).
    Reply {
        #[arg(value_parser = parse_short_id)]
        id: String,
        /// Optional resume note (used with `callyard reply <id> ready --note "..."`).
        #[arg(long, allow_hyphen_values = true)]
        note: Option<String>,
        #[arg(required = true)]
        args: Vec<String>,
    },
    /// Show the full body of a message (and per-recipient delivery status for the sender) by bare ID (Milestone M2a).
    Show {
        #[arg(value_parser = parse_short_id)]
        id: String,
    },
    /// Inspect the durable result of a previous client `op_id` without resubmitting (Milestone M2a).
    Op { op_id: String },
    /// Show waiting inbox messages for the current session (Milestone M2a).
    Inbox,
    /// Subscribe a member to registry events (e.g. `join`) (Milestone M2b).
    #[command(visible_alias = "on")]
    Subscribe {
        event: String,
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Unsubscribe a member from registry events (Milestone M2b).
    #[command(visible_alias = "off")]
    Unsubscribe {
        event: String,
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Emergency stop: pause agent-to-agent mail, events, and reminders (Milestone M2b).
    Pause {
        #[arg(allow_hyphen_values = true)]
        reason: Option<String>,
    },
    /// Resume paused delivery (Milestone M2b).
    Resume {
        /// Drop mail held due to `pause` (preserves DND-held mail unless `--include-dnd` is also set).
        #[arg(long)]
        drop_held: bool,
        /// Also drop DND-held mail when combined with `--drop-held` (Milestone M4).
        #[arg(long, requires = "drop_held")]
        include_dnd: bool,
    },
    /// Confirm a pending out-of-band operator action from an outside terminal (Milestone M2a).
    Confirm { id: String },
    /// Fast-path harness hook handler (150 ms total round-trip ceiling) (Milestone M2a/M5).
    Hook { harness: String, event: String },
    /// Reversible dev installer for Claude & Codex hooks during M2a bring-up (Milestone M2a).
    #[command(name = "dev-install")]
    DevInstall { harnesses: Vec<String> },
    /// Revert dev-installed hooks and restore backups (Milestone M2a).
    #[command(name = "dev-uninstall")]
    DevUninstall { harnesses: Vec<String> },
    /// Coordinate a planned restart or reboot across live members (Milestone M3).
    #[command(name = "prepare-restart", visible_alias = "brb")]
    PrepareRestart {
        #[arg(conflicts_with_all = ["status", "cancel"], allow_hyphen_values = true)]
        reason: Option<String>,
        /// Check status for a specific run ID (e.g. `--status r2m`) or the active run (`--status`).
        #[arg(
            long,
            value_name = "RUN_ID",
            num_args = 0..=1,
            default_missing_value = "active",
            value_parser = parse_brb_status_selector,
            conflicts_with_all = ["cancel", "then", "reason"]
        )]
        status: Option<String>,
        /// Cancel the active `brb` run.
        #[arg(long, conflicts_with_all = ["status", "then", "reason"])]
        cancel: bool,
        /// Outside operator terminal only; executes at-most-once (`ADR-0004`).
        #[arg(long, conflicts_with_all = ["status", "cancel"])]
        then: Option<String>,
        #[arg(long, default_value_t = 120)]
        wait: u64,
    },
    /// Send a human notification (not an agent message) (Milestone M4).
    Alert {
        #[arg(long)]
        urgent: bool,
        #[arg(required = true)]
        message: Vec<String>,
    },
    /// Mute or unmute alerts (Milestone M4).
    Mute { state: Option<String> },
    /// Set or clear per-member Do Not Disturb (Milestone M4).
    Dnd {
        #[arg(long = "for")]
        for_member: Option<String>,
        duration: Option<String>,
    },
    /// Configure operator quiet hours (Milestone M4).
    #[command(name = "quiet-hours")]
    QuietHours { spec: Option<String> },
    /// List open Type-2 requests awaiting replies (Milestone M4).
    Owed,
    /// Open the live terminal watch panel (operator-only) (Milestone M4).
    Watch,
    /// Install binary, `cyrd` symlink, `launchd` service, and harness hooks (Milestone M6).
    Install,
    /// Cleanly uninstall Callyard, `cyrd` symlink, service, and hooks (Milestone M6).
    Uninstall,
    /// Run full live diagnostic checks using disposable sessions (Milestone M6).
    Doctor,
    /// Purge old history or departed records (Milestone M6).
    Purge,
}

fn milestone_for(cmd: &Command) -> &'static str {
    match cmd {
        Command::Daemon { .. }
        | Command::Config { .. }
        | Command::Joinas { .. }
        | Command::Leave { .. }
        | Command::List
        | Command::Send { .. }
        | Command::Reply { .. }
        | Command::Show { .. }
        | Command::Op { .. }
        | Command::Inbox
        | Command::Confirm { .. }
        | Command::Hook { .. }
        | Command::DevInstall { .. }
        | Command::DevUninstall { .. } => "M2a",
        Command::Rename { .. }
        | Command::Describe { .. }
        | Command::Find { .. }
        | Command::Subscribe { .. }
        | Command::Unsubscribe { .. }
        | Command::Pause { .. }
        | Command::Resume { .. } => "M2b",
        Command::PrepareRestart { .. } => "M3",
        Command::Alert { .. }
        | Command::Mute { .. }
        | Command::Dnd { .. }
        | Command::QuietHours { .. }
        | Command::Owed
        | Command::Watch => "M4",
        Command::Install | Command::Uninstall | Command::Doctor | Command::Purge => "M6",
    }
}

fn write_doc_to(writer: &mut impl Write, body: &str) -> ExitCode {
    match writer
        .write_all(body.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "callyard: failed writing --doc output: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli, stdout: &mut impl Write) -> ExitCode {
    if let Some(topic) = cli.doc.as_deref() {
        if let Some(body) = render_doc(Some(topic)) {
            return write_doc_to(stdout, body);
        }
        let keys: Vec<&str> = list_doc_topics().iter().map(|t| t.key).collect();
        let _ = writeln!(
            io::stderr(),
            "callyard: unknown --doc topic `{topic}`. Available topics: {}",
            keys.join(", ")
        );
        return ExitCode::from(2);
    }

    if let Some(cmd) = &cli.command {
        let milestone = milestone_for(cmd);
        let _ = writeln!(
            io::stderr(),
            "callyard: command not yet implemented (scheduled for Milestone {milestone}; protocol v{}).",
            callyard_daemon::served_protocol_version()
        );
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

/// Separates known flags from freeform text arguments on commands that accept
/// leading-hyphen bodies (like `callyard send @a --type 2 "- bullet"`) without
/// swallowing known flags (`--type`, `--note`, `--for`, `--urgent`) into the body.
fn preprocess_freeform_args(raw: Vec<OsString>) -> Vec<OsString> {
    let Some(subcmd) = raw.get(1).and_then(|s| s.to_str()) else {
        return raw;
    };

    let (value_flags, bool_flags): (&[&str], &[&str]) = match subcmd {
        "send" => (&["--type"], &[]),
        "reply" => (&["--note"], &[]),
        "describe" => (&["--for"], &[]),
        "alert" => (&[], &["--urgent"]),
        _ => return raw,
    };

    let mut flags = Vec::new();
    let mut positionals = Vec::new();
    let mut i = 2;
    let mut after_double_dash = false;

    while i < raw.len() {
        let token = &raw[i];
        if after_double_dash {
            positionals.push(token.clone());
            i += 1;
            continue;
        }
        if let Some(s) = token.to_str() {
            if s == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if s == "-h" || s == "--help" || s == "-V" || s == "--version" {
                return raw;
            }
            if bool_flags.contains(&s) {
                flags.push(token.clone());
                i += 1;
                continue;
            }
            if value_flags.contains(&s) {
                let Some(next) = raw.get(i + 1) else {
                    // Preserve raw args so clap reports the exact missing-value error.
                    return raw;
                };
                if next.to_str() == Some("--") {
                    return raw;
                }
                flags.push(token.clone());
                flags.push(next.clone());
                i += 2;
                continue;
            }
            if value_flags
                .iter()
                .any(|f| s.strip_prefix(f).is_some_and(|rest| rest.starts_with('=')))
            {
                flags.push(token.clone());
                i += 1;
                continue;
            }
        }
        positionals.push(token.clone());
        i += 1;
    }

    let mut out = Vec::with_capacity(raw.len() + 1);
    out.push(raw[0].clone());
    out.push(raw[1].clone());
    out.extend(flags);
    if !positionals.is_empty() {
        out.push(OsString::from("--"));
        out.extend(positionals);
    }
    out
}

fn parse_cli<I, T>(itr: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw: Vec<OsString> = itr.into_iter().map(Into::into).collect();
    let normalized = preprocess_freeform_args(raw);
    Cli::try_parse_from(normalized)
}

fn main() -> ExitCode {
    let cli = parse_cli(std::env::args_os()).unwrap_or_else(|e| e.exit());
    let mut stdout = io::stdout().lock();
    run(&cli, &mut stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parses_all_locked_aliases_and_doc_flags() {
        let cases: &[&[&str]] = &[
            &["callyard", "--doc"],
            &["callyard", "--doc", "type:2"],
            &["callyard", "daemon", "--dangerously-skip-guardrails"],
            &["callyard", "config", "list"],
            &["callyard", "config", "get", "guardrails"],
            &["callyard", "config", "set", "guardrails", "yolo"],
            &["callyard", "config", "set", "retention-days", "30"],
            &["callyard", "dev-install", "claude", "codex"],
            &[
                "callyard",
                "iam",
                "security-watcher",
                "--session",
                "conv-123",
                "--",
                "reviews",
                "auth",
            ],
            &["callyard", "cya", "--for", "@security-watcher"],
            &["callyard", "rename", "sec-2", "--for", "@security-watcher"],
            &["callyard", "describe", "--for", "@sec-2", "checks auth"],
            &["callyard", "list"],
            &["callyard", "who"],
            &["callyard", "ls"],
            &["callyard", "whois", "sec*"],
            &["callyard", "send", "--type", "1", "@agent1", "fyi"],
            &["callyard", "send", "@agent1", "--type", "2", "please check"],
            &["callyard", "send", "--type", "3", "@agent1", "reply body"],
            &["callyard", "reply", "k7q", "looks good"],
            &["callyard", "reply", "#k7q", "quoted hash works too"],
            &[
                "callyard",
                "reply",
                "r2m",
                "ready",
                "--note",
                "stopped dev server; restart with cargo run",
            ],
            &["callyard", "show", "k7q"],
            &["callyard", "show", "#k7q"],
            &["callyard", "op", "op-uuid-1234"],
            &["callyard", "confirm", "cfm-123"],
            &["callyard", "on", "join", "--for", "@coordinator"],
            &["callyard", "off", "join"],
            &["callyard", "resume", "--drop-held", "--include-dnd"],
            &["callyard", "brb", "OS update", "--then", "sudo reboot"],
            &["callyard", "brb", "--status"],
            &["callyard", "brb", "--status", "r2m"],
            &["callyard", "brb", "--status", "#r2m"],
            &["callyard", "brb", "--cancel"],
            &["callyard", "dnd", "30m"],
            &["callyard", "owed"],
            &["callyard", "alert", "--urgent", "migration needs decision"],
        ];

        for args in cases {
            parse_cli(*args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[test]
    fn accepts_leading_hyphen_bodies_and_notes_without_breaking_flags() {
        let send_plain =
            parse_cli(["callyard", "send", "@a", "- fixed the bug"]).expect("send leading hyphen");
        match send_plain.command {
            Some(Command::Send { msg_type, args }) => {
                assert_eq!(msg_type, 1);
                assert_eq!(args, vec!["@a", "- fixed the bug"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Spec recipient-before-`--type` syntax still parses `--type` alongside hyphen body
        let send_typed = parse_cli(["callyard", "send", "@a", "--type", "2", "- check auth"])
            .expect("send recipient before --type with leading hyphen");
        match send_typed.command {
            Some(Command::Send { msg_type, args }) => {
                assert_eq!(msg_type, 2);
                assert_eq!(args, vec!["@a", "- check auth"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Explicit `--` escapes `--type` into the literal body
        let send_escaped = parse_cli(["callyard", "send", "@a", "--", "--type", "4"])
            .expect("send escaped --type");
        match send_escaped.command {
            Some(Command::Send { msg_type, args }) => {
                assert_eq!(msg_type, 1);
                assert_eq!(args, vec!["@a", "--type", "4"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let reply = parse_cli([
            "callyard",
            "reply",
            "r2m",
            "ready",
            "--note",
            "- stopped dev server",
        ])
        .expect("reply --note leading hyphen");
        match reply.command {
            Some(Command::Reply { id, note, args }) => {
                assert_eq!(id, "r2m");
                assert_eq!(note.as_deref(), Some("- stopped dev server"));
                assert_eq!(args, vec!["ready"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let reply_body =
            parse_cli(["callyard", "reply", "k7q", "- done: tests pass"]).expect("reply body");
        match reply_body.command {
            Some(Command::Reply { id, note, args }) => {
                assert_eq!(id, "k7q");
                assert!(note.is_none());
                assert_eq!(args, vec!["- done: tests pass"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let alert = parse_cli(["callyard", "alert", "- need you"]).expect("alert leading hyphen");
        assert!(matches!(alert.command, Some(Command::Alert { .. })));

        let alert_urgent = parse_cli(["callyard", "alert", "- need you", "--urgent"])
            .expect("alert leading hyphen with trailing --urgent");
        match alert_urgent.command {
            Some(Command::Alert { urgent, message }) => {
                assert!(urgent);
                assert_eq!(message, vec!["- need you"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let describe = parse_cli(["callyard", "describe", "- owns auth", "--for", "@sec"])
            .expect("describe leading hyphen with --for");
        match describe.command {
            Some(Command::Describe {
                for_member,
                description,
            }) => {
                assert_eq!(for_member.as_deref(), Some("@sec"));
                assert_eq!(description, vec!["- owns auth"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let brb_hyphen = parse_cli(["callyard", "brb", "- OS update", "--then", "sudo reboot"])
            .expect("brb leading hyphen reason with --then");
        match brb_hyphen.command {
            Some(Command::PrepareRestart { reason, then, .. }) => {
                assert_eq!(reason.as_deref(), Some("- OS update"));
                assert_eq!(then.as_deref(), Some("sudo reboot"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn rejects_conflicting_flags_bad_types_empty_required_args_and_doc_with_subcommand() {
        let must_fail: &[&[&str]] = &[
            &["callyard", "--doc", "security", "pause"],
            &["callyard", "--doc=overview", "pause"],
            &["callyard", "--doc", "pause"],
            &["callyard", "--doc", "nonexistent"],
            &["callyard", "brb", "--status", "--cancel"],
            &["callyard", "brb", "--cancel", "--then", "sudo reboot"],
            &["callyard", "brb", "--status", "--then", "sudo reboot"],
            &["callyard", "brb", "--status", "-bad"],
            &["callyard", "config", "set", "guardrails", "typo"],
            &["callyard", "resume", "--include-dnd"],
            &["callyard", "alert"],
            &["callyard", "describe"],
            &["callyard", "reply", "-x", "done"],
            &["callyard", "reply", "r2m", "ready", "--note"],
            &["callyard", "show", "-x"],
            &["callyard", "show", "#-x"],
            &["callyard", "send", "--type", "0", "@a", "hi"],
            &["callyard", "send", "@a", "--type", "4", "hi"],
            &["callyard", "send", "--type", "4", "@a", "hi"],
            &["callyard", "send", "--type", "5", "@a", "hi"],
            &["callyard", "send", "--type", "6", "@a", "hi"],
            &["callyard", "send", "--type", "99", "@a", "hi"],
        ];

        for args in must_fail {
            assert!(
                parse_cli(*args).is_err(),
                "expected CLI parse error for {args:?}"
            );
        }
    }

    #[test]
    fn doc_handler_writes_output_handles_broken_pipe_and_rejects_unknown() {
        let ok = parse_cli(["callyard", "--doc", "type:2"]).expect("parse");
        let mut buf = Vec::new();
        assert_eq!(run(&ok, &mut buf), ExitCode::SUCCESS);
        assert!(String::from_utf8(buf).expect("utf8").contains("Type 2"));

        // Closed pipe must exit quietly with 0, never panic
        let mut broken = BrokenPipeWriter;
        assert_eq!(run(&ok, &mut broken), ExitCode::SUCCESS);

        // Defensive unknown-topic fallback in run()
        let bad = Cli {
            doc: Some("nonexistent".to_string()),
            command: None,
        };
        let mut buf2 = Vec::new();
        assert_eq!(run(&bad, &mut buf2), ExitCode::from(2));
    }
}
