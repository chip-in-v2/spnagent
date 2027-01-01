use clap::{Args, Parser, Subcommand};
use ep_lib::macos_ctl::{Controller, Paths, Role, validate_home_path};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "spnagentctl", version, about = "Configure SPN Agent on macOS")]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Show the files and LaunchAgent changes without applying them"
    )]
    dry_run: bool,

    #[arg(long, global = true, value_name = "PATH", hide = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize or update macOS configuration
    #[command(name = "set-up")]
    SetUp {
        #[arg(value_name = "SPN_MANAGER_HOSTNAME")]
        hostname: String,
    },
    /// Manage a provider LaunchAgent
    Provider(ProviderCommand),
    /// Manage a consumer LaunchAgent
    Consumer(ConsumerCommand),
    /// Remove SPN Agent LaunchAgents and optionally user data
    Uninstall {
        /// Also remove configuration, endpoint definitions, certificates, and logs
        #[arg(long)]
        remove_data: bool,
    },
}

#[derive(Debug, Args)]
struct ProviderCommand {
    #[command(subcommand)]
    action: ProviderAction,
}

#[derive(Debug, Args)]
struct ConsumerCommand {
    #[command(subcommand)]
    action: ConsumerAction,
}

#[derive(Debug, Subcommand)]
enum ProviderAction {
    /// Add or update an endpoint LaunchAgent
    Add {
        #[arg(value_name = "PROVIDER_ID")]
        id: String,
        #[arg(value_name = "HOST:PORT", value_parser = Controller::validate_forward_address)]
        address: String,
    },
    /// Stop and remove an endpoint LaunchAgent
    Remove {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Restart an endpoint LaunchAgent
    Restart {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Show launchd status for an endpoint
    Status {
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum ConsumerAction {
    /// Add or update an endpoint LaunchAgent
    Add {
        #[arg(value_name = "CONSUMER_ID")]
        id: String,
        #[arg(value_name = "PORT_NUMBER", value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Stop and remove an endpoint LaunchAgent
    Remove {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Restart an endpoint LaunchAgent
    Restart {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Show launchd status for an endpoint
    Status {
        #[arg(value_name = "ID")]
        id: String,
    },
}

enum EndpointAction {
    Add { id: String, address: String },
    Remove { id: String },
    Restart { id: String },
    Status { id: String },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("spnagentctl: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let home = cli
        .home
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or_else(|| "HOME is not set; pass --home for tests or set HOME".to_owned())?;
    validate_home_path(&home)?;
    let controller = Controller::new(Paths::from_home(home), cli.dry_run);

    match cli.command {
        Command::SetUp { hostname } => {
            let path = controller.set_up(&hostname)?;
            println!("Configuration: {}", path.display());
        }
        Command::Provider(command) => {
            let action = match command.action {
                ProviderAction::Add { id, address } => EndpointAction::Add { id, address },
                ProviderAction::Remove { id } => EndpointAction::Remove { id },
                ProviderAction::Restart { id } => EndpointAction::Restart { id },
                ProviderAction::Status { id } => EndpointAction::Status { id },
            };
            execute_endpoint(&controller, Role::Provider, action)?
        }
        Command::Consumer(command) => {
            let action = match command.action {
                ConsumerAction::Add { id, port } => EndpointAction::Add {
                    id,
                    address: port.to_string(),
                },
                ConsumerAction::Remove { id } => EndpointAction::Remove { id },
                ConsumerAction::Restart { id } => EndpointAction::Restart { id },
                ConsumerAction::Status { id } => EndpointAction::Status { id },
            };
            execute_endpoint(&controller, Role::Consumer, action)?
        }
        Command::Uninstall { remove_data } => {
            controller.uninstall(remove_data)?;
            println!(
                "Uninstalled SPN Agent LaunchAgents; {}",
                if remove_data {
                    "user data removed"
                } else {
                    "user data retained"
                }
            );
        }
    }
    Ok(())
}

fn execute_endpoint(
    controller: &Controller,
    role: Role,
    action: EndpointAction,
) -> Result<(), String> {
    let role_name = match role {
        Role::Provider => "provider",
        Role::Consumer => "consumer",
    };
    match action {
        EndpointAction::Add { id, address } => {
            let local_address = match role {
                Role::Provider => address,
                Role::Consumer => format!("127.0.0.1:{address}"),
            };
            let plist = controller.add_with_address(role, &id, &local_address)?;
            println!(
                "{} {id} configured at {local_address}; LaunchAgent: {}",
                role_name,
                plist.display()
            );
        }
        EndpointAction::Remove { id } => {
            controller.remove(role, &id)?;
            println!("{role_name} {id} removed");
        }
        EndpointAction::Restart { id } => {
            controller.restart(role, &id)?;
            println!("{role_name} {id} restarted");
        }
        EndpointAction::Status { id } => {
            println!("{}", controller.status(role, &id)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn exposes_version_and_help() {
        let mut command = Cli::command();
        assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
        let help = command.render_long_help().to_string();
        assert!(help.contains("spnagentctl"));
        assert!(help.contains("set-up"));
        assert!(help.contains("uninstall"));
    }

    #[test]
    fn rejects_invalid_ports_and_missing_arguments() {
        assert!(
            Cli::try_parse_from([
                "spnagentctl",
                "provider",
                "add",
                "provider-1",
                "host.example:0"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "spnagentctl",
                "provider",
                "add",
                "provider-1",
                "host.example:15900"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["spnagentctl", "provider", "add", "provider-1", "15900"]).is_err()
        );
        assert!(Cli::try_parse_from(["spnagentctl", "consumer", "add", "consumer-1"]).is_err());
        assert!(
            Cli::try_parse_from(["spnagentctl", "consumer", "add", "consumer-1", "65535",]).is_ok()
        );
    }
}
