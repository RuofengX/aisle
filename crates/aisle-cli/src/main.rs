use std::process::ExitCode;

use aisle_cli::cli::Cli;
use aisle_cli::commands;
use aisle_cli::output::{explain_error, is_stdout_tty};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let missing_subcommand = matches!(
                err.kind(),
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::MissingSubcommand
            );
            if missing_subcommand && !is_stdout_tty() {
                println!("aisle 可用子命令：");
                let cmd = <Cli as CommandFactory>::command();
                for sub in cmd.get_subcommands() {
                    let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
                    println!("  aisle {:20} {}", sub.get_name(), about);
                }
                println!("使用 `aisle --help` 查看完整参数；管理操作需要本机 aisled 运行。");
                return ExitCode::SUCCESS;
            }
            let _ = err.print();
            return if matches!(err.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };

    match commands::run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("错误：{}", explain_error(&err));
            ExitCode::FAILURE
        }
    }
}
