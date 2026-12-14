// INPUT: clap CLI 参数（--root 与子命令 run / ack / list / probe / gate / execute / cancel / authorize / doctor / init）
// OUTPUT: 二进制入口 main，将各子命令路由到对应模块并以协议退出码（0/1/2/3/4）退出
// POS: fleet 统一 CLI 二进制入口

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use fleet::archive::{run_doctor, run_init};
use fleet::dispatch::{run_ack, run_dispatch, run_list};
use fleet::executor::{run_cancel, run_execute};
use fleet::gate::run_gate;
use fleet::runtime::{build_probe_json, format_authorized_key_line, resolve_root};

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
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Pick an available host and dispatch a named task
    Run {
        task: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        pairs: Vec<String>,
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
}

fn dispatch_cli(root: &Path, command: Commands) -> i32 {
    match command {
        Commands::Run { task, pairs } => run_dispatch(root, &task, &pairs),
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
    }
}

fn main() {
    let cli = Cli::parse();
    let root = resolve_root(cli.root.as_deref());
    let code = dispatch_cli(&root, cli.command);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn cli_parses_all_subcommands_and_trailing_hyphen_args() {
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
        match cli.command {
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
        match gate_cli.command {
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
        match exec_cli.command {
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
        match auth_cli.command {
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
        match init_cli.command {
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
