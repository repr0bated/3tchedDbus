//! List agent definitions or serve the supervised unified planner.

use op_agents::{builtin_agent_descriptors, dbus_service::start_unified_execution_service};
use op_core::BusType;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "Usage: dbus-agent --list | dbus-agent [--system] --unified-execution";

enum Mode {
    Help,
    List,
    Plan(BusType),
}

fn parse_mode(args: impl Iterator<Item = String>) -> anyhow::Result<Mode> {
    let mut bus = BusType::Session;
    let mut plan = false;
    let mut list = false;
    for arg in args {
        match arg.as_str() {
            "--system" => bus = BusType::System,
            "--unified-execution" => plan = true,
            "--list" => list = true,
            "--help" | "-h" => return Ok(Mode::Help),
            _ => anyhow::bail!("{USAGE}"),
        }
    }
    Ok(if list { Mode::List } else if plan { Mode::Plan(bus) } else { Mode::Help })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("op_agents=info".parse()?))
        .init();

    match parse_mode(std::env::args().skip(1))? {
        Mode::Help => eprintln!("{USAGE}"),
        Mode::List => {
            for descriptor in builtin_agent_descriptors() {
                println!("{} - {}", descriptor.agent_type, descriptor.description);
            }
        }
        Mode::Plan(bus) => {
            let _conn = start_unified_execution_service(bus).await?;
            tokio::signal::ctrl_c().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_agents_cannot_start_a_service_even_with_planner_flags() {
        let mode = |args: &[&str]| parse_mode(args.iter().map(|arg| (*arg).to_owned()));
        assert!(matches!(mode(&["--system", "--unified-execution"]), Ok(Mode::Plan(BusType::System))));
        assert!(matches!(mode(&["--list"]), Ok(Mode::List)));
        assert!(mode(&["--system", "rust-pro"]).is_err());
        assert!(mode(&["python_pro", "instance"]).is_err());
        assert!(mode(&["--unified-execution", "rust-pro"]).is_err());
    }
}
