//! `aisled` 二进制入口：解析严格 CLI 参数并运行守护进程直到 SIGTERM/SIGINT。

use std::process::ExitCode;

use aisle_node::config::{USAGE, parse_cli_args};
use aisle_node::daemon::run_daemon;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let cli = match parse_cli_args(args) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("aisled: {err}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match run_daemon(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aisled: daemon exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
