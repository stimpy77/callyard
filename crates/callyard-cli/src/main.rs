//! Single binary entrypoint for Callyard (`callyard`, symlinked as `cyrd` on install).

use std::process::ExitCode;

use callyard_protocol::{list_doc_topics, parse_short_id, render_doc};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "callyard",
    version,
    about = "Callyard — local message runtime for cross-harness agent sessions",
    arg_required_else_help = true
)]
struct Cli {
    /// Print embedded protocol documentation (works offline and inside sandboxes).
    /// Pass an optional topic such as `type:2`, `brb`, `events`, `alerts`, or `security`.
    #[arg(long = "doc", value_name = "TOPIC", num_args = 0..=1, default_missing_value = "overview")]
    doc: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the per-user background broker daemon (Milestone M2).
    Daemon,
    /// Join the current session to the yard under a unique name (Milestone M2).
    #[command(visible_alias = "iam")]
    Joinas {
        name: Option<String>,
        #[arg(long)]
        reclaim: bool,
        #[arg(last = true)]
        description: Vec<String>,
    },
    /// Leave the yard and end subscriptions (Milestone M2).
    #[command(visible_alias = "cya")]
    Leave,
    /// Rename a joined member (Milestone M2).
    Rename { new_name: String },
    /// Update a member's description (Milestone M2).
    Describe { description: Vec<String> },
    /// List every member in the yard (Milestone M2).
    #[command(visible_aliases = ["who", "ls"])]
    List,
    /// Search members by name or description with wildcards (Milestone M2).
    #[command(visible_alias = "whois")]
    Find { term: String },
    /// Send a message to one or more `@members` or `@all` (Milestone M2).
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
    /// Reply to a message, event, or `brb` notice by bare ID (e.g. `k7q`; quoted `"#k7q"` also accepted) (Milestone M2).
    Reply {
        #[arg(value_parser = parse_short_id)]
        id: String,
        /// Optional resume note (used with `callyard reply <id> ready --note "..."`).
        #[arg(long)]
        note: Option<String>,
        #[arg(required = true)]
        args: Vec<String>,
    },
    /// Show the full body of a truncated message by bare ID (e.g. `k7q`; quoted `"#k7q"` also accepted) (Milestone M2).
    Show {
        #[arg(value_parser = parse_short_id)]
        id: String,
    },
    /// Show waiting inbox messages for the current session (Milestone M2).
    Inbox,
    /// Subscribe a member to registry events (e.g. `join`) (Milestone M2).
    #[command(visible_alias = "on")]
    Subscribe {
        event: String,
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Unsubscribe a member from registry events (Milestone M2).
    #[command(visible_alias = "off")]
    Unsubscribe {
        event: String,
        #[arg(long = "for")]
        for_member: Option<String>,
    },
    /// Emergency stop: pause agent-to-agent mail, events, and reminders (Milestone M2).
    Pause { reason: Option<String> },
    /// Resume paused delivery (Milestone M2).
    Resume {
        #[arg(long)]
        drop_held: bool,
    },
    /// Confirm a pending out-of-band operator action (Milestone M2).
    Confirm { id: String },
    /// Fast-path harness hook handler (Milestone M2/M5).
    Hook { harness: String, event: String },
    /// Coordinate a planned restart or reboot across live members (Milestone M3).
    #[command(name = "prepare-restart", visible_alias = "brb")]
    PrepareRestart {
        reason: Option<String>,
        #[arg(long)]
        cancel: bool,
        #[arg(long)]
        then: Option<String>,
        #[arg(long, default_value_t = 120)]
        wait: u64,
    },
    /// Send a human notification (not an agent message) (Milestone M4).
    Alert {
        #[arg(long)]
        urgent: bool,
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
    /// Open the live terminal watch panel (Milestone M4).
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
        Command::Daemon
        | Command::Joinas { .. }
        | Command::Leave
        | Command::Rename { .. }
        | Command::Describe { .. }
        | Command::List
        | Command::Find { .. }
        | Command::Send { .. }
        | Command::Reply { .. }
        | Command::Show { .. }
        | Command::Inbox
        | Command::Subscribe { .. }
        | Command::Unsubscribe { .. }
        | Command::Pause { .. }
        | Command::Resume { .. }
        | Command::Confirm { .. }
        | Command::Hook { .. } => "M2",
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

fn run(cli: &Cli) -> ExitCode {
    if let Some(topic) = cli.doc.as_deref() {
        if let Some(body) = render_doc(Some(topic)) {
            print!("{body}");
            return ExitCode::SUCCESS;
        }
        let keys: Vec<&str> = list_doc_topics().iter().map(|t| t.key).collect();
        eprintln!(
            "callyard: unknown --doc topic `{topic}`. Available topics: {}",
            keys.join(", ")
        );
        return ExitCode::from(2);
    }

    if let Some(cmd) = &cli.command {
        let milestone = milestone_for(cmd);
        eprintln!(
            "callyard: command not yet implemented (scheduled for Milestone {milestone}; protocol v{}).",
            callyard_daemon::served_protocol_version()
        );
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    run(&cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_locked_aliases_and_doc_flags() {
        let cases: &[&[&str]] = &[
            &["callyard", "--doc"],
            &["callyard", "--doc", "type:2"],
            &[
                "callyard",
                "iam",
                "security-watcher",
                "--",
                "reviews",
                "auth",
            ],
            &["callyard", "cya"],
            &["callyard", "list"],
            &["callyard", "who"],
            &["callyard", "ls"],
            &["callyard", "whois", "sec*"],
            &["callyard", "send", "--type", "1", "@agent1", "fyi"],
            &["callyard", "send", "--type", "2", "@agent1", "please check"],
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
            &["callyard", "on", "join", "--for", "@coordinator"],
            &["callyard", "off", "join"],
            &["callyard", "brb", "OS update", "--then", "sudo reboot"],
            &["callyard", "brb", "--cancel"],
            &["callyard", "dnd", "30m"],
            &["callyard", "owed"],
            &["callyard", "alert", "--urgent", "migration needs decision"],
        ];

        for args in cases {
            Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[test]
    fn reply_parses_note_and_normalizes_short_id() {
        let cli =
            Cli::try_parse_from(["callyard", "reply", "#R2M", "ready", "--note", "saved work"])
                .expect("parse reply with --note");
        match cli.command {
            Some(Command::Reply { id, note, args }) => {
                assert_eq!(id, "r2m");
                assert_eq!(note.as_deref(), Some("saved work"));
                assert_eq!(args, vec!["ready"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn send_rejects_broker_only_and_out_of_range_message_types() {
        for forbidden in ["0", "4", "5", "6", "99"] {
            let err = Cli::try_parse_from(["callyard", "send", "--type", forbidden, "@a", "hi"]);
            assert!(
                err.is_err(),
                "expected `callyard send --type {forbidden}` to be rejected"
            );
        }
    }

    #[test]
    fn doc_handler_succeeds_for_known_and_fails_for_unknown() {
        let ok = Cli::try_parse_from(["callyard", "--doc", "type:2"]).expect("parse");
        assert_eq!(run(&ok), ExitCode::SUCCESS);

        let bad = Cli::try_parse_from(["callyard", "--doc", "nonexistent"]).expect("parse");
        assert_eq!(run(&bad), ExitCode::from(2));
    }
}
