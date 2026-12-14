//! 守护进程入口。

use std::path::PathBuf;

use clap::Parser;

use aisle::config::{Config, Paths};

#[derive(Parser)]
#[command(name = "aisled", version, about = "aisle 守护进程")]
struct Cli {
    /// 状态目录。缺省为 ~/.local/share/aisle。
    #[arg(long)]
    dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let paths = Paths::resolve(cli.dir);
    let config = Config::load(&paths)?;
    aisle::daemon::run(paths, config).await
}
