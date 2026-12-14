// INPUT: clap CLI 参数（--root 与可选子命令 ui / run / ask / sessions / ps / stats / ack / list / probe / gate / execute / cancel / authorize / doctor / init / invite / join / callers / revoke / update）
// OUTPUT: 二进制入口 main，无子命令默认启动 TUI，或将各子命令路由到对应模块并以协议退出码（0/1/2/3/4）退出
// POS: fleet 统一 CLI 二进制入口

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use fleet::archive::{run_doctor, run_init};
use fleet::ask::{run_ask, run_sessions, AskOptions};
use fleet::dispatch::{run_ack, run_dispatch, run_list};
use fleet::executor::{run_cancel, run_execute};
use fleet::gate::run_gate;
use fleet::invite::{run_callers, run_invite, run_join, run_revoke};
use fleet::monitor::{run_ps_with_format, run_stats, PsFormat};
use fleet::runtime::{build_probe_json, format_authorized_key_line, resolve_root};
use fleet::tui::run_tui;
use fleet::update::{maybe_print_update_notice, run_update};

#[derive(Debug, Parser)]
#[command(
    name = "fleet",
    version,
    about = "Cross-machine named task dispatcher over SSH forced commands"
)]
struct Cli {
    /// Override fleet workspace root directory
    #[arg(long, global = true, value_name = "PATH")]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Open the interactive live TUI dashboard
    Ui,
    /// Pick an available host and dispatch a named task
    Run {
        task: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        pairs: Vec<String>,
    },
    /// Ask a remote agent with optional spec file and local session tracking
    Ask {
        #[arg(default_value = "")]
        prompt: String,
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
        #[arg(long = "as")]
        alias: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        last: bool,
        #[arg(long, default_value = "agy")]
        task: String,
    },
    /// List locally saved agent sessions
    Sessions,
    /// Show active jobs, slots, and device locks
    Ps {
        /// Output compact plain text instead of a card
        #[arg(long)]
        plain: bool,
        /// Output single-line JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent job statistics
    Stats {
        #[arg(long, default_value_t = 7)]
        since: u64,
        #[arg(long)]
        caller: Option<String>,
    },
    /// Acknowledge a waiting human step for a running job
    Ack { job_id: String, id: String },
    /// List configured hosts from fleet/hosts.json
    List,
    /// Print local host probe JSON
    Probe {
        #[arg(long, default_value = "local", value_name = "NAME")]
        caller: String,
    },
    /// SSH forced-command gate entrypoint
    Gate {
        #[arg(long, value_name = "NAME")]
        caller: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Execute a named task locally
    Execute {
        #[arg(long, default_value = "local", value_name = "NAME")]
        caller: String,
        job_id: String,
        task: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        pairs: Vec<String>,
    },
    /// Cancel a running job
    Cancel { job_id: String },
    /// Generate an authorized_keys forced-command line for a caller
    Authorize {
        caller: String,
        pubkey_file: PathBuf,
        #[arg(long = "from", value_name = "PATTERN")]
        from: Vec<String>,
        #[arg(long, value_name = "YYYYMMDD")]
        expires: Option<String>,
    },
    /// Check local fleet configuration and environment health
    Doctor,
    /// Initialize a fleet workspace skeleton
    Init {
        #[arg(long, value_name = "NAME")]
        peer_name: Option<String>,
        #[arg(long, value_name = "ALIAS")]
        peer_ssh: Option<String>,
    },
    /// Serve a one-time invite URL for a new caller
    Invite {
        caller: String,
        #[arg(long)]
        tasks: Option<String>,
        #[arg(long, default_value_t = 600)]
        ttl: u64,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, value_name = "HOST")]
        host: Option<String>,
    },
    /// Join a fleet host using an invite URL
    Join { url: String },
    /// List authorized callers
    Callers,
    /// Revoke an authorized caller
    Revoke { caller: String },
    /// Check and self-update fleet to the latest GitHub Release
    Update {
        #[arg(long)]
        check: bool,
    },
}

fn ps_format(plain: bool, json: bool) -> PsFormat {
    if json {
        PsFormat::Json
    } else if plain {
        PsFormat::Plain
    } else {
        PsFormat::Card
    }
}

fn dispatch_cli(root: &Path, command: Commands) -> i32 {
    match command {
        Commands::Ui => run_tui(root),
        Commands::Run { task, pairs } => run_dispatch(root, &task, &pairs),
        Commands::Ask {
            prompt,
            file,
            alias,
            session,
            last,
            task,
        } => run_ask(
            root,
            &AskOptions {
                prompt,
                file,
                alias,
                session,
                last,
                task,
            },
        ),
        Commands::Sessions => run_sessions(root),
        Commands::Ps { plain, json } => run_ps_with_format(root, ps_format(plain, json)),
        Commands::Stats { since, caller } => run_stats(root, since, caller.as_deref()),
        Commands::Ack { job_id, id } => run_ack(root, &job_id, &id),
        Commands::List => run_list(root),
        Commands::Probe { caller } => match build_probe_json(root, &caller) {
            Ok(val) => match serde_json::to_string(&val) {
                Ok(line) => {
                    println!("{line}");
                    0
                }
                Err(e) => {
                    eprintln!("probe: {e}");
                    4
                }
            },
            Err(e) => {
                eprintln!("probe: {e}");
                4
            }
        },
        Commands::Gate { caller, cmd } => run_gate(root, caller.as_deref(), &cmd),
        Commands::Execute {
            caller,
            job_id,
            task,
            pairs,
        } => run_execute(root, &caller, &job_id, &task, &pairs),
        Commands::Cancel { job_id } => run_cancel(root, &job_id),
        Commands::Authorize {
            caller,
            pubkey_file,
            from,
            expires,
        } => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("fleet"));
            let gate_cmd = PathBuf::from(format!("{} gate", exe.display()));
            match format_authorized_key_line(
                &gate_cmd,
                &caller,
                &pubkey_file,
                &from,
                expires.as_deref(),
            ) {
                Ok(line) => {
                    println!("{line}");
                    0
                }
                Err(e) => {
                    eprintln!("authorize: {e}");
                    2
                }
            }
        }
        Commands::Doctor => {
            let (ok, lines) = run_doctor(root);
            for line in lines {
                println!("{line}");
            }
            if ok {
                0
            } else {
                4
            }
        }
        Commands::Init {
            peer_name,
            peer_ssh,
        } => match run_init(root, peer_name.as_deref(), peer_ssh.as_deref()) {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
                0
            }
            Err(e) => {
                eprintln!("init: {e}");
                4
            }
        },
        Commands::Invite {
            caller,
            tasks,
            ttl,
            port,
            host,
        } => run_invite(root, &caller, tasks.as_deref(), ttl, port, host.as_deref()),
        Commands::Join { url } => run_join(root, &url),
        Commands::Callers => run_callers(root),
        Commands::Revoke { caller } => run_revoke(root, &caller),
        Commands::Update { check } => run_update(check),
    }
}

fn should_check_update(cmd: Option<&Commands>) -> bool {
    matches!(
        cmd,
        Some(
            Commands::Run { .. }
                | Commands::Ask { .. }
                | Commands::Sessions
                | Commands::Ps { json: false, .. }
                | Commands::Stats { .. }
                | Commands::List
                | Commands::Doctor
                | Commands::Invite { .. }
                | Commands::Join { .. }
                | Commands::Callers
                | Commands::Revoke { .. }
        )
    )
}

fn main() {
    let cli = Cli::parse();
    let root = resolve_root(cli.root.as_deref());
    let notify_update = should_check_update(cli.command.as_ref());
    let code = match cli.command {
        Some(cmd) => dispatch_cli(&root, cmd),
        None => run_tui(&root),
    };
    if notify_update {
        maybe_print_update_notice(&root);
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn cli_parses_all_subcommands_and_trailing_hyphen_args() {
        let bare_cli = Cli::try_parse_from(["fleet"]).unwrap();
        assert!(bare_cli.command.is_none());
        assert!(!should_check_update(bare_cli.command.as_ref()));

        let bare_with_root = Cli::try_parse_from(["fleet", "--root", "/tmp/ws"]).unwrap();
        assert_eq!(bare_with_root.root, Some(PathBuf::from("/tmp/ws")));
        assert!(bare_with_root.command.is_none());

        let ui_cli = Cli::try_parse_from(["fleet", "ui"]).unwrap();
        assert!(matches!(ui_cli.command, Some(Commands::Ui)));
        assert!(!should_check_update(ui_cli.command.as_ref()));

        let cli = Cli::try_parse_from([
            "fleet",
            "--root",
            "/tmp/ws",
            "run",
            "midscene-ios",
            "script=smoke.mjs",
            "arg=-v",
        ])
        .unwrap();
        assert_eq!(cli.root, Some(PathBuf::from("/tmp/ws")));
        match cli.command.unwrap() {
            Commands::Run { task, pairs } => {
                assert_eq!(task, "midscene-ios");
                assert_eq!(pairs, vec!["script=smoke.mjs", "arg=-v"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let gate_cli = Cli::try_parse_from([
            "fleet",
            "gate",
            "--caller",
            "alice",
            "run",
            "j1",
            "t1",
            "arg=-x",
        ])
        .unwrap();
        match gate_cli.command.unwrap() {
            Commands::Gate { caller, cmd } => {
                assert_eq!(caller.as_deref(), Some("alice"));
                assert_eq!(cmd, vec!["run", "j1", "t1", "arg=-x"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let exec_cli = Cli::try_parse_from([
            "fleet",
            "execute",
            "--caller",
            "bob",
            "j1",
            "t1",
            "flag=-z",
        ])
        .unwrap();
        match exec_cli.command.unwrap() {
            Commands::Execute {
                caller,
                job_id,
                task,
                pairs,
            } => {
                assert_eq!(caller, "bob");
                assert_eq!(job_id, "j1");
                assert_eq!(task, "t1");
                assert_eq!(pairs, vec!["flag=-z"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let auth_cli = Cli::try_parse_from([
            "fleet",
            "authorize",
            "alice",
            "/tmp/id.pub",
            "--from",
            "10.0.0.0/8",
            "--from",
            "192.168.1.1",
            "--expires",
            "20261231",
        ])
        .unwrap();
        match auth_cli.command.unwrap() {
            Commands::Authorize {
                caller,
                pubkey_file,
                from,
                expires,
            } => {
                assert_eq!(caller, "alice");
                assert_eq!(pubkey_file, PathBuf::from("/tmp/id.pub"));
                assert_eq!(from, vec!["10.0.0.0/8", "192.168.1.1"]);
                assert_eq!(expires.as_deref(), Some("20261231"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let init_cli = Cli::try_parse_from([
            "fleet",
            "init",
            "--peer-name",
            "mac2",
            "--peer-ssh",
            "fleet-mac2",
        ])
        .unwrap();
        match init_cli.command.unwrap() {
            Commands::Init {
                peer_name,
                peer_ssh,
            } => {
                assert_eq!(peer_name.as_deref(), Some("mac2"));
                assert_eq!(peer_ssh.as_deref(), Some("fleet-mac2"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(Cli::try_parse_from(["fleet", "ack", "j1", "h1"]).is_ok());
        assert!(Cli::try_parse_from(["fleet", "list"]).is_ok());
        assert!(Cli::try_parse_from(["fleet", "probe", "--caller", "alice"]).is_ok());
        assert!(Cli::try_parse_from(["fleet", "cancel", "j1"]).is_ok());
        assert!(Cli::try_parse_from(["fleet", "doctor"]).is_ok());

        let invite_default = Cli::try_parse_from(["fleet", "invite", "alice"]).unwrap();
        match invite_default.command.unwrap() {
            Commands::Invite {
                caller,
                tasks,
                ttl,
                port,
                host,
            } => {
                assert_eq!(caller, "alice");
                assert_eq!(tasks, None);
                assert_eq!(ttl, 600);
                assert_eq!(port, 0);
                assert_eq!(host, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let invite_opts = Cli::try_parse_from([
            "fleet",
            "invite",
            "bob",
            "--tasks",
            "prepare-ios,midscene-ios",
            "--ttl",
            "300",
            "--port",
            "8080",
        ])
        .unwrap();
        match invite_opts.command.unwrap() {
            Commands::Invite {
                caller,
                tasks,
                ttl,
                port,
                host,
            } => {
                assert_eq!(caller, "bob");
                assert_eq!(tasks.as_deref(), Some("prepare-ios,midscene-ios"));
                assert_eq!(ttl, 300);
                assert_eq!(port, 8080);
                assert_eq!(host, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let invite_host =
            Cli::try_parse_from(["fleet", "invite", "kai", "--host", "192.168.5.207"]).unwrap();
        match invite_host.command.unwrap() {
            Commands::Invite {
                caller,
                tasks,
                ttl,
                port,
                host,
            } => {
                assert_eq!(caller, "kai");
                assert_eq!(tasks, None);
                assert_eq!(ttl, 600);
                assert_eq!(port, 0);
                assert_eq!(host.as_deref(), Some("192.168.5.207"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let join_cli =
            Cli::try_parse_from(["fleet", "join", "http://192.168.1.10:8080/join/tok1"]).unwrap();
        match join_cli.command.unwrap() {
            Commands::Join { url } => assert_eq!(url, "http://192.168.1.10:8080/join/tok1"),
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(matches!(
            Cli::try_parse_from(["fleet", "callers"]).unwrap().command,
            Some(Commands::Callers)
        ));

        let revoke_cli = Cli::try_parse_from(["fleet", "revoke", "alice"]).unwrap();
        match revoke_cli.command.unwrap() {
            Commands::Revoke { caller } => assert_eq!(caller, "alice"),
            other => panic!("unexpected command: {other:?}"),
        }

        let ask_default = Cli::try_parse_from(["fleet", "ask", "check build"]).unwrap();
        assert!(should_check_update(ask_default.command.as_ref()));
        match ask_default.command.unwrap() {
            Commands::Ask {
                prompt,
                file,
                alias,
                session,
                last,
                task,
            } => {
                assert_eq!(prompt, "check build");
                assert_eq!(file, None);
                assert_eq!(alias, None);
                assert_eq!(session, None);
                assert!(!last);
                assert_eq!(task, "agy");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let ask_opts = Cli::try_parse_from([
            "fleet",
            "ask",
            "-f",
            "docs/spec.md",
            "--as",
            "feat1",
            "--session",
            "sess-123",
            "--last",
            "--task",
            "claude",
            "implement it",
        ])
        .unwrap();
        match ask_opts.command.unwrap() {
            Commands::Ask {
                prompt,
                file,
                alias,
                session,
                last,
                task,
            } => {
                assert_eq!(prompt, "implement it");
                assert_eq!(file, Some(PathBuf::from("docs/spec.md")));
                assert_eq!(alias.as_deref(), Some("feat1"));
                assert_eq!(session.as_deref(), Some("sess-123"));
                assert!(last);
                assert_eq!(task, "claude");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let sessions_cli = Cli::try_parse_from(["fleet", "sessions"]).unwrap();
        assert!(should_check_update(sessions_cli.command.as_ref()));
        assert!(matches!(sessions_cli.command, Some(Commands::Sessions)));

        let ps_cli = Cli::try_parse_from(["fleet", "ps"]).unwrap();
        assert!(should_check_update(ps_cli.command.as_ref()));
        assert!(matches!(
            ps_cli.command,
            Some(Commands::Ps {
                plain: false,
                json: false
            })
        ));
        assert_eq!(ps_format(false, false), PsFormat::Card);

        let ps_plain = Cli::try_parse_from(["fleet", "ps", "--plain"]).unwrap();
        assert!(should_check_update(ps_plain.command.as_ref()));
        assert!(matches!(
            ps_plain.command,
            Some(Commands::Ps {
                plain: true,
                json: false
            })
        ));
        assert_eq!(ps_format(true, false), PsFormat::Plain);

        let ps_json = Cli::try_parse_from(["fleet", "ps", "--json"]).unwrap();
        assert!(!should_check_update(ps_json.command.as_ref()));
        assert!(matches!(
            ps_json.command,
            Some(Commands::Ps {
                plain: false,
                json: true
            })
        ));
        assert_eq!(ps_format(false, true), PsFormat::Json);

        let ps_both = Cli::try_parse_from(["fleet", "ps", "--plain", "--json"]).unwrap();
        assert!(!should_check_update(ps_both.command.as_ref()));
        assert_eq!(ps_format(true, true), PsFormat::Json);

        let stats_default = Cli::try_parse_from(["fleet", "stats"]).unwrap();
        assert!(should_check_update(stats_default.command.as_ref()));
        match stats_default.command.unwrap() {
            Commands::Stats { since, caller } => {
                assert_eq!(since, 7);
                assert_eq!(caller, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let stats_opts =
            Cli::try_parse_from(["fleet", "stats", "--since", "30", "--caller", "alice"]).unwrap();
        match stats_opts.command.unwrap() {
            Commands::Stats { since, caller } => {
                assert_eq!(since, 30);
                assert_eq!(caller.as_deref(), Some("alice"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn dispatch_cli_runs_init_doctor_list_and_authorize() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        assert_eq!(
            dispatch_cli(
                root,
                Commands::Init {
                    peer_name: Some("mac2".into()),
                    peer_ssh: Some("fleet-mac2".into()),
                }
            ),
            0
        );
        assert_eq!(dispatch_cli(root, Commands::List), 0);
        assert_eq!(dispatch_cli(root, Commands::Doctor), 0);

        let key_path = root.join("id.pub");
        fs::write(&key_path, "ssh-ed25519 AAAATEST user@host\n").unwrap();
        assert_eq!(
            dispatch_cli(
                root,
                Commands::Authorize {
                    caller: "alice".into(),
                    pubkey_file: key_path,
                    from: vec!["10.0.0.0/8".into()],
                    expires: Some("20261231".into()),
                }
            ),
            0
        );

        let bad_key = root.join("missing.pub");
        assert_eq!(
            dispatch_cli(
                root,
                Commands::Authorize {
                    caller: "alice".into(),
                    pubkey_file: bad_key,
                    from: vec![],
                    expires: None,
                }
            ),
            2
        );
    }
}
