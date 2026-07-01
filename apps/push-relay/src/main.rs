use clap::Parser;
use tracing_subscriber::EnvFilter;

use lumina_server::{load_or_generate_key, ServerConfig, start_push_relay};

#[derive(Parser)]
#[command(name = "lumina-push-relay", version, about = "Lumina push notification relay")]
struct Cli {
    /// Path to config file
    #[arg(short = 'c', long)]
    config: Option<String>,

    /// Override HTTP port
    #[arg(short = 'p', long)]
    port: Option<u16>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .json()
        .with_target(true)
        .with_current_span(true)
        .with_env_filter(
            EnvFilter::from_default_env()
                .add_directive("lumina_server=info".parse()?)
                .add_directive("lumina_core=info".parse()?)
                .add_directive("tower_http=warn".parse()?),
        )
        .init();

    let server_key = load_or_generate_key("data/server_key.bin").await;
    let mut config = ServerConfig::from_env(&server_key)?;
    if let Some(port) = cli.port {
        config.http_port = port;
    }

    start_push_relay(config, server_key).await
}
