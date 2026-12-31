use std::{os::unix::fs::PermissionsExt, process::Command};

use serde_json::Value;
use tempfile::TempDir;

fn command(home: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_spnagentctl"));
    command.env("HOME", home.path());
    command
}

#[test]
fn version_matches_crate_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_spnagentctl"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("spnagentctl {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn changes_home_and_dry_run_does_not_write_endpoint_files() {
    let home = tempfile::tempdir().unwrap();
    let setup = command(&home)
        .args(["set-up", "spn-manager.example.invalid"])
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );

    let config_path = home
        .path()
        .join("Library/Application Support/spnagent/config.json");
    let config: Value = serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(config["manager_hostname"], "spn-manager.example.invalid");
    assert_eq!(
        std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let add = command(&home)
        .args([
            "--dry-run",
            "provider",
            "add",
            "test-provider",
            "service.example.invalid.:15900",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    assert!(
        String::from_utf8_lossy(&add.stdout)
            .contains("configured at service.example.invalid.:15900")
    );
    assert!(
        !home
            .path()
            .join("Library/LaunchAgents/chip-in-v2.spnagent.provider.test-provider.plist")
            .exists()
    );
}
