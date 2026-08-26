use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "homectl", about = "HomeKhelper administration CLI")]
struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:9080")]
    server: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Status,
    Plugins,
    Performance,
    Policy { resource: String, action: String },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = reqwest::Client::new();
    match cli.command {
        Command::Status => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/health", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Plugins => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/plugins", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Performance => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/performance", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Policy { resource, action } => {
            let value: serde_json::Value = client
                .post(format!("{}/api/v1/policy/check", cli.server))
                .json(&serde_json::json!({"resource":resource,"action":action,"context":{}}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
    }
    Ok(())
}
