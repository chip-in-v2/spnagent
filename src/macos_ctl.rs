use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

pub const DEFAULT_HUB_PORT: u16 = 4433;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Provider,
    Consumer,
}

impl Role {
    pub fn plural(self) -> &'static str {
        match self {
            Self::Provider => "providers",
            Self::Consumer => "consumers",
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Provider => "spnagent-provider",
            Self::Consumer => "spnagent-consumer",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GlobalConfig {
    pub version: u32,
    pub manager_hostname: String,
    pub hub_hostname: String,
    pub hub_port: u16,
    pub trust_certificate: PathBuf,
    pub client_certificate: PathBuf,
    pub client_key: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointConfig {
    pub version: u32,
    pub id: String,
    pub role: Role,
    pub hub_hostname: String,
    pub hub_port: u16,
    pub local_address: String,
    pub trust_certificate: PathBuf,
    pub client_certificate: PathBuf,
    pub client_key: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Paths {
    pub home: PathBuf,
    pub support: PathBuf,
    pub config: PathBuf,
    pub providers: PathBuf,
    pub consumers: PathBuf,
    pub logs: PathBuf,
    pub launch_agents: PathBuf,
    pub certs: PathBuf,
}

impl Paths {
    pub fn from_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let support = home
            .join("Library")
            .join("Application Support")
            .join("spnagent");
        let launch_agents = home.join("Library").join("LaunchAgents");
        Self {
            config: support.join("config.json"),
            providers: support.join("providers"),
            consumers: support.join("consumers"),
            logs: support.join("logs"),
            certs: launch_agents.join("spnagent").join("certs"),
            home,
            support,
            launch_agents,
        }
    }

    pub fn endpoint_config(&self, role: Role, id: &str) -> PathBuf {
        let directory = match role {
            Role::Provider => &self.providers,
            Role::Consumer => &self.consumers,
        };
        directory.join(format!("{id}.json"))
    }

    pub fn plist(&self, role: Role, id: &str) -> PathBuf {
        self.launch_agents.join(format!(
            "chip-in-v2.spnagent.{}.{}.plist",
            role.plural().trim_end_matches('s'),
            id
        ))
    }

    pub fn legacy_config(&self) -> PathBuf {
        self.launch_agents.join("spnagent").join("config.json")
    }
}

#[derive(Clone)]
pub struct Controller {
    paths: Paths,
    dry_run: bool,
    launchctl: Arc<dyn Launchctl>,
    binary_dir: Option<PathBuf>,
}

impl Controller {
    pub fn new(paths: Paths, dry_run: bool) -> Self {
        Self {
            paths,
            dry_run,
            launchctl: Arc::new(SystemLaunchctl),
            binary_dir: None,
        }
    }

    #[cfg(test)]
    fn for_test(paths: Paths, launchctl: Arc<dyn Launchctl>, binary_dir: PathBuf) -> Self {
        Self {
            paths,
            dry_run: false,
            launchctl,
            binary_dir: Some(binary_dir),
        }
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn set_up(&self, manager_hostname: &str) -> Result<PathBuf, String> {
        validate_paths(&self.paths)?;
        let manager_hostname = validate_hostname(manager_hostname)?;
        if self.dry_run {
            return Ok(self.paths.config.clone());
        }

        self.ensure_directories()?;
        self.migrate_legacy_config()?;
        let mut config = if self.paths.config.exists() {
            read_json(&self.paths.config)?
        } else {
            GlobalConfig {
                version: 1,
                manager_hostname: manager_hostname.clone(),
                hub_hostname: manager_hostname.clone(),
                hub_port: DEFAULT_HUB_PORT,
                trust_certificate: self.paths.certs.join("hub-ca.crt"),
                client_certificate: self.paths.certs.join("client.crt"),
                client_key: self.paths.certs.join("client.key"),
            }
        };
        config.manager_hostname = manager_hostname.clone();
        if config.hub_hostname.is_empty() {
            config.hub_hostname = manager_hostname;
        }
        validate_hostname(&config.hub_hostname)?;
        validate_file_path(&config.trust_certificate, "Hub CA")?;
        validate_file_path(&config.client_certificate, "client certificate")?;
        validate_file_path(&config.client_key, "private key")?;
        write_json_secure(&self.paths.config, &config)?;
        validate_existing_key(&config.client_key)?;
        Ok(self.paths.config.clone())
    }

    pub fn add(&self, role: Role, id: &str, port: u16) -> Result<PathBuf, String> {
        validate_paths(&self.paths)?;
        validate_id(id)?;
        if port == 0 {
            return Err("port must be between 1 and 65535".into());
        }
        let global = self.load_global_for_action()?;
        let endpoint = EndpointConfig {
            version: 1,
            id: id.into(),
            role,
            hub_hostname: global.hub_hostname,
            hub_port: global.hub_port,
            local_address: format!("127.0.0.1:{port}"),
            trust_certificate: global.trust_certificate,
            client_certificate: global.client_certificate,
            client_key: global.client_key,
        };
        validate_existing_key(&endpoint.client_key)?;
        if !self.dry_run {
            require_readable_file(&endpoint.trust_certificate, "Hub CA")?;
            require_readable_file(&endpoint.client_certificate, "client certificate")?;
            require_readable_file(&endpoint.client_key, "private key")?;
        }
        let config_path = self.paths.endpoint_config(role, id);
        let plist_path = self.paths.plist(role, id);
        let binary = self.installed_binary(role)?;
        let plist = build_plist(role, &endpoint, &binary, &self.paths)?;

        if self.dry_run {
            return Ok(plist_path);
        }
        self.ensure_directories()?;
        write_json_secure(&config_path, &endpoint)?;
        write_plist_secure(&plist_path, &plist)?;
        self.replace_launch_agent(role, id, &plist_path)?;
        Ok(plist_path)
    }

    pub fn remove(&self, role: Role, id: &str) -> Result<(), String> {
        validate_paths(&self.paths)?;
        validate_id(id)?;
        let plist_path = self.paths.plist(role, id);
        let config_path = self.paths.endpoint_config(role, id);
        if self.dry_run {
            return Ok(());
        }
        if !plist_path.exists() && !config_path.exists() {
            return Err(format!("{role:?} {id} is not registered"));
        }
        self.bootout_if_loaded(role, id, &plist_path)?;
        remove_file(&plist_path)?;
        remove_file(&config_path)?;
        Ok(())
    }

    pub fn restart(&self, role: Role, id: &str) -> Result<(), String> {
        validate_paths(&self.paths)?;
        validate_id(id)?;
        let plist_path = self.paths.plist(role, id);
        if !self.dry_run && !plist_path.exists() {
            return Err(format!("{role:?} {id} is not registered"));
        }
        if !self.dry_run {
            let service = service_name(role, id);
            self.run_launchctl(&["kickstart", "-k", &service])?;
        }
        Ok(())
    }

    pub fn status(&self, role: Role, id: &str) -> Result<String, String> {
        validate_paths(&self.paths)?;
        validate_id(id)?;
        let plist_path = self.paths.plist(role, id);
        if self.dry_run {
            return Ok(format!("Would inspect {}", service_name(role, id)));
        }
        if !plist_path.exists() {
            return Err(format!("{role:?} {id} is not registered"));
        }
        let service = service_name(role, id);
        let output = self.run_launchctl(&["print", &service])?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    pub fn uninstall(&self, remove_data: bool) -> Result<(), String> {
        validate_paths(&self.paths)?;
        if self.dry_run {
            return Ok(());
        }
        if !self.paths.launch_agents.exists() && !remove_data {
            return Ok(());
        }
        for role in [Role::Provider, Role::Consumer] {
            let prefix = format!(
                "chip-in-v2.spnagent.{}.",
                role.plural().trim_end_matches('s')
            );
            if !self.paths.launch_agents.exists() {
                continue;
            }
            let entries = fs::read_dir(&self.paths.launch_agents)
                .map_err(|e| format!("cannot read {}: {e}", self.paths.launch_agents.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("cannot enumerate LaunchAgents: {e}"))?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let Some(id) = name
                    .strip_prefix(&prefix)
                    .and_then(|rest| rest.strip_suffix(".plist"))
                else {
                    continue;
                };
                validate_id(id)?;
                self.remove(role, id)?;
            }
        }
        if remove_data {
            remove_tree(&self.paths.support)?;
            remove_tree(&self.paths.launch_agents.join("spnagent"))?;
        }
        Ok(())
    }

    fn ensure_directories(&self) -> Result<(), String> {
        for path in [
            &self.paths.support,
            &self.paths.providers,
            &self.paths.consumers,
            &self.paths.logs,
            &self.paths.certs,
        ] {
            ensure_secure_dir(path)?;
        }
        Ok(())
    }

    fn installed_binary(&self, role: Role) -> Result<PathBuf, String> {
        let binary = if let Some(directory) = &self.binary_dir {
            directory.join(role.binary_name())
        } else {
            installed_binary(role)?
        };
        if !binary.is_file() {
            return Err(format!("required binary is missing: {}", binary.display()));
        }
        Ok(binary)
    }

    fn migrate_legacy_config(&self) -> Result<(), String> {
        let legacy = self.paths.legacy_config();
        if self.paths.config.exists() || !legacy.exists() {
            return Ok(());
        }
        let legacy_metadata = fs::symlink_metadata(&legacy)
            .map_err(|e| format!("cannot inspect legacy config: {e}"))?;
        validate_owned_regular_file(&legacy_metadata)?;
        let contents = fs::read(&legacy)
            .map_err(|e| format!("cannot read legacy config {}: {e}", legacy.display()))?;
        write_private_file(&self.paths.config, &contents)?;
        Ok(())
    }

    fn load_global_for_action(&self) -> Result<GlobalConfig, String> {
        if !self.paths.config.exists() {
            return Err(
                "spnagent is not configured; run `spnagentctl set-up <hostname>` first".into(),
            );
        }
        let config: GlobalConfig = read_json(&self.paths.config)?;
        validate_hostname(&config.hub_hostname)?;
        validate_file_path(&config.trust_certificate, "Hub CA")?;
        validate_file_path(&config.client_certificate, "client certificate")?;
        validate_file_path(&config.client_key, "private key")?;
        Ok(config)
    }

    fn replace_launch_agent(&self, role: Role, id: &str, plist_path: &Path) -> Result<(), String> {
        self.bootout_if_loaded(role, id, plist_path)?;
        let domain = domain_target();
        let plist_argument = path_as_str(plist_path)?;
        if let Err(error) = self.run_launchctl(&["bootstrap", &domain, plist_argument]) {
            let _ = fs::remove_file(plist_path);
            return Err(error);
        }
        println!("Registered {}", service_name(role, id));
        Ok(())
    }

    fn bootout_if_loaded(&self, role: Role, id: &str, plist_path: &Path) -> Result<(), String> {
        let service = service_name(role, id);
        let status = self.launchctl.execute(&["print", &service])?;
        if status.success {
            let domain = domain_target();
            let plist_path = path_as_str(plist_path)?;
            self.run_launchctl(&["bootout", &domain, plist_path])?;
        } else {
            let stderr = String::from_utf8_lossy(&status.stderr);
            if !stderr.contains("Could not find service") && !stderr.contains("No such process") {
                return Err(format!("launchctl print failed: {}", stderr.trim()));
            }
        }
        Ok(())
    }

    fn run_launchctl(&self, arguments: &[&str]) -> Result<LaunchOutput, String> {
        let output = self.launchctl.execute(arguments)?;
        if output.success {
            return Ok(output);
        }
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        let stderr = diagnostic.trim();
        Err(format!(
            "launchctl failed: {}",
            if stderr.is_empty() {
                "no diagnostic output"
            } else {
                stderr
            }
        ))
    }
}

pub fn validate_id(id: &str) -> Result<String, String> {
    if id.is_empty()
        || id.len() > 128
        || id.contains("..")
        || !id.as_bytes()[0].is_ascii_alphanumeric()
        || !id
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
    {
        return Err(
            "ID must start with an ASCII letter or digit, contain at most 128 letters, digits, dots, underscores, or hyphens, and cannot contain '..'"
                .into(),
        );
    }
    Ok(id.to_owned())
}

pub fn validate_hostname(hostname: &str) -> Result<String, String> {
    let valid = !hostname.is_empty()
        && hostname.len() <= 253
        && !hostname.starts_with('.')
        && !hostname.ends_with('.')
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if !valid {
        return Err("hostname must be a valid DNS hostname without a scheme, path, or port".into());
    }
    Ok(hostname.to_owned())
}

pub fn service_name(role: Role, id: &str) -> String {
    format!(
        "gui/{}/chip-in-v2.spnagent.{}.{}",
        user_id(),
        role.plural().trim_end_matches('s'),
        id
    )
}

fn domain_target() -> String {
    format!("gui/{}", user_id())
}

fn user_id() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

pub fn validate_home_path(home: &Path) -> Result<(), String> {
    let text = home
        .to_str()
        .ok_or_else(|| "HOME must be valid UTF-8".to_owned())?;
    if text.is_empty()
        || !home.is_absolute()
        || home
            .components()
            .any(|component| component.as_os_str() == "..")
        || text.chars().any(|character| {
            character.is_control() || " \t;$&|`'\"\\<>(){}[]*?!~#".contains(character)
        })
    {
        return Err("HOME path contains unsupported shell metacharacters".into());
    }
    Ok(())
}

fn validate_paths(paths: &Paths) -> Result<(), String> {
    validate_home_path(&paths.home)
}

fn validate_file_path(path: &Path, description: &str) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{description} path must be valid UTF-8"))?;
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component.as_os_str() == "..")
        || text.chars().any(|character| {
            character.is_control() || " \t;$&|`'\"\\<>(){}[]*?!~#".contains(character)
        })
    {
        return Err(format!(
            "{description} path contains traversal or unsupported shell metacharacters"
        ));
    }
    Ok(())
}

fn path_as_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

pub fn build_plist(
    role: Role,
    config: &EndpointConfig,
    binary: &Path,
    paths: &Paths,
) -> Result<plist::Value, String> {
    let mut environment = plist::Dictionary::new();
    environment.insert(
        "SPN_HUB_HOSTNAME".into(),
        config.hub_hostname.clone().into(),
    );
    environment.insert("SPN_HUB_PORT".into(), config.hub_port.to_string().into());
    environment.insert(
        "SPN_AGENT_TRUST_CERTIFICATE_ROOT".into(),
        config
            .trust_certificate
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    environment.insert(
        "SPN_AGENT_CLIENT_CERTIFICATE".into(),
        config
            .client_certificate
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    environment.insert(
        "SPN_AGENT_CLIENT_CERTIFICATE_KEY".into(),
        config.client_key.to_string_lossy().into_owned().into(),
    );
    environment.insert(
        match role {
            Role::Provider => "FORWARD_ADDRESS",
            Role::Consumer => "BIND_ADDRESS",
        }
        .into(),
        config.local_address.clone().into(),
    );
    environment.insert("RUST_LOG".into(), "info".into());

    let label = format!(
        "chip-in-v2.spnagent.{}.{}",
        role.plural().trim_end_matches('s'),
        config.id
    );
    let mut dictionary = plist::Dictionary::new();
    dictionary.insert("Label".into(), label.into());
    dictionary.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![binary.to_string_lossy().into_owned().into()]),
    );
    dictionary.insert(
        "EnvironmentVariables".into(),
        plist::Value::Dictionary(environment),
    );
    dictionary.insert("RunAtLoad".into(), true.into());
    dictionary.insert("KeepAlive".into(), true.into());
    dictionary.insert(
        "StandardOutPath".into(),
        paths
            .logs
            .join(format!("{}-{}.log", role.plural(), config.id))
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    dictionary.insert(
        "StandardErrorPath".into(),
        paths
            .logs
            .join(format!("{}-{}.error.log", role.plural(), config.id))
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    Ok(plist::Value::Dictionary(dictionary))
}

fn installed_binary(role: Role) -> Result<PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|e| format!("cannot determine spnagentctl installation path: {e}"))?;
    let binary = executable
        .parent()
        .ok_or_else(|| "spnagentctl installation path has no parent directory".to_owned())?
        .join(role.binary_name());
    if !binary.is_file() {
        return Err(format!("required binary is missing: {}", binary.display()));
    }
    Ok(binary)
}

fn ensure_secure_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_owned_directory(&metadata)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        }
        Err(error) => return Err(format!("cannot inspect {}: {error}", path.display())),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot secure {}: {e}", path.display()))
}

fn validate_owned_directory(metadata: &fs::Metadata) -> Result<(), String> {
    if !metadata.file_type().is_dir() {
        return Err("configured directory is not a real directory".into());
    }
    if metadata.uid() != user_id() {
        return Err("configured directory is not owned by the current user".into());
    }
    Ok(())
}

fn validate_owned_regular_file(metadata: &fs::Metadata) -> Result<(), String> {
    if !metadata.file_type().is_file() {
        return Err("configured file is not a regular file".into());
    }
    if metadata.uid() != user_id() {
        return Err("configured file is not owned by the current user".into());
    }
    Ok(())
}

fn validate_existing_key(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect private key {}: {e}", path.display()))?;
    validate_owned_regular_file(&metadata)?;
    if metadata.mode() & 0o777 != 0o600 {
        return Err(format!(
            "private key {} must have mode 0600",
            path.display()
        ));
    }
    Ok(())
}

fn require_readable_file(path: &Path, description: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot use {description} {}: {e}", path.display()))?;
    validate_owned_regular_file(&metadata)?;
    if metadata.mode() & 0o400 == 0 {
        return Err(format!("{description} {} is not readable", path.display()));
    }
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    validate_owned_regular_file(&metadata)?;
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "configuration file {} must have mode 0600",
            path.display()
        ));
    }
    let contents = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_slice(&contents)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))
}

fn write_json_secure<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let contents =
        serde_json::to_vec_pretty(value).map_err(|e| format!("cannot encode JSON: {e}"))?;
    write_private_file(path, &contents)
}

fn write_plist_secure(path: &Path, value: &plist::Value) -> Result<(), String> {
    let mut contents = Vec::new();
    plist::to_writer_xml(&mut contents, value).map_err(|e| format!("cannot encode plist: {e}"))?;
    write_private_file(path, &contents)
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
        validate_owned_regular_file(&metadata)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.write_all(contents)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("cannot flush {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot secure {}: {e}", path.display()))
}

fn remove_file(path: &Path) -> Result<(), String> {
    if path.exists() {
        fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
    }
    Ok(())
}

fn remove_tree(path: &Path) -> Result<(), String> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))
    } else {
        Ok(())
    }
}

trait Launchctl: Send + Sync {
    fn execute(&self, arguments: &[&str]) -> Result<LaunchOutput, String>;
}

struct SystemLaunchctl;

impl Launchctl for SystemLaunchctl {
    fn execute(&self, arguments: &[&str]) -> Result<LaunchOutput, String> {
        let output = Command::new("launchctl")
            .args(arguments)
            .output()
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    "launchctl is unavailable; this command must run on macOS".to_owned()
                } else {
                    format!("cannot execute launchctl: {e}")
                }
            })?;
        Ok(LaunchOutput {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

struct LaunchOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, sync::Mutex};
    use tempfile::TempDir;

    fn test_paths() -> (TempDir, Paths) {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(temp.path());
        (temp, paths)
    }

    fn endpoint(role: Role) -> EndpointConfig {
        EndpointConfig {
            version: 1,
            id: "test-agent".into(),
            role,
            hub_hostname: "hub.example.invalid".into(),
            hub_port: 4433,
            local_address: "127.0.0.1:15900".into(),
            trust_certificate: PathBuf::from("/certs/ca.crt"),
            client_certificate: PathBuf::from("/certs/client.crt"),
            client_key: PathBuf::from("/certs/client.key"),
        }
    }

    #[derive(Default)]
    struct MockLaunchctl {
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl Launchctl for MockLaunchctl {
        fn execute(&self, arguments: &[&str]) -> Result<LaunchOutput, String> {
            self.calls
                .lock()
                .unwrap()
                .push(arguments.iter().map(|value| (*value).to_owned()).collect());
            Ok(LaunchOutput {
                success: true,
                stdout: b"running".to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    fn configured_controller(paths: Paths, temp: &Path) -> (Controller, Arc<MockLaunchctl>) {
        let binary_dir = temp.join("bin");
        fs::create_dir_all(&binary_dir).unwrap();
        fs::write(binary_dir.join("spnagent-provider"), b"provider").unwrap();
        fs::write(binary_dir.join("spnagent-consumer"), b"consumer").unwrap();
        let launchctl = Arc::new(MockLaunchctl::default());
        let controller = Controller::for_test(
            paths,
            Arc::clone(&launchctl) as Arc<dyn Launchctl>,
            binary_dir,
        );
        controller.set_up("manager.example.invalid").unwrap();
        for path in [
            controller.paths.certs.join("hub-ca.crt"),
            controller.paths.certs.join("client.crt"),
            controller.paths.certs.join("client.key"),
        ] {
            fs::write(&path, b"test certificate").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (controller, launchctl)
    }

    #[test]
    fn validates_hostnames_and_ids() {
        assert!(validate_hostname("spn-manager.example.invalid").is_ok());
        assert!(validate_hostname("https://hub.example").is_err());
        assert!(validate_hostname("hub.example:4433").is_err());
        assert!(validate_id("provider_1.2-test").is_ok());
        for invalid in ["../provider", "a b", "a$b", "a..b", ""] {
            assert!(validate_id(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn creates_structured_plist_without_secret_content() {
        let (_temp, paths) = test_paths();
        let config = endpoint(Role::Provider);
        let value = build_plist(
            Role::Provider,
            &config,
            Path::new("/opt/homebrew/bin/spnagent-provider"),
            &paths,
        )
        .unwrap();
        let dictionary = value.as_dictionary().unwrap();
        assert_eq!(
            dictionary["Label"].as_string(),
            Some("chip-in-v2.spnagent.provider.test-agent")
        );
        let environment = dictionary["EnvironmentVariables"].as_dictionary().unwrap();
        assert_eq!(
            environment["FORWARD_ADDRESS"].as_string(),
            Some("127.0.0.1:15900")
        );
        assert_eq!(
            environment["SPN_AGENT_CLIENT_CERTIFICATE_KEY"].as_string(),
            Some("/certs/client.key")
        );
        assert!(!environment.contains_key("TOKEN"));
    }

    #[test]
    fn setup_creates_secure_directories_and_config() {
        let (_temp, paths) = test_paths();
        let controller = Controller::new(paths.clone(), false);
        controller.set_up("spn-manager.example.invalid").unwrap();
        let config: GlobalConfig = read_json(&paths.config).unwrap();
        assert_eq!(config.manager_hostname, "spn-manager.example.invalid");
        for directory in [
            &paths.support,
            &paths.providers,
            &paths.consumers,
            &paths.logs,
            &paths.certs,
        ] {
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            fs::metadata(&paths.config).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn setup_reuses_existing_values() {
        let (_temp, paths) = test_paths();
        ensure_secure_dir(&paths.support).unwrap();
        let original = GlobalConfig {
            version: 1,
            manager_hostname: "old.example".into(),
            hub_hostname: "hub.example".into(),
            hub_port: 5443,
            trust_certificate: paths.certs.join("custom-ca.crt"),
            client_certificate: paths.certs.join("custom-client.crt"),
            client_key: paths.certs.join("custom-client.key"),
        };
        write_json_secure(&paths.config, &original).unwrap();
        let controller = Controller::new(paths.clone(), false);
        controller.set_up("new.example").unwrap();
        let updated: GlobalConfig = read_json(&paths.config).unwrap();
        assert_eq!(updated.manager_hostname, "new.example");
        assert_eq!(updated.hub_hostname, "hub.example");
        assert_eq!(updated.hub_port, 5443);
    }

    #[test]
    fn migrates_legacy_config() {
        let (_temp, paths) = test_paths();
        ensure_secure_dir(&paths.launch_agents.join("spnagent")).unwrap();
        let legacy: GlobalConfig = GlobalConfig {
            version: 1,
            manager_hostname: "manager.example".into(),
            hub_hostname: "hub.example".into(),
            hub_port: 4433,
            trust_certificate: PathBuf::from("/certs/ca.crt"),
            client_certificate: PathBuf::from("/certs/client.crt"),
            client_key: PathBuf::from("/certs/client.key"),
        };
        write_json_secure(&paths.legacy_config(), &legacy).unwrap();
        Controller::new(paths.clone(), false)
            .set_up("manager.example")
            .unwrap();
        assert_eq!(read_json::<GlobalConfig>(&paths.config).unwrap(), legacy);
    }

    #[test]
    fn endpoint_configs_differ_by_role() {
        let (_temp, paths) = test_paths();
        let provider = endpoint(Role::Provider);
        let consumer = endpoint(Role::Consumer);
        assert_ne!(
            paths.endpoint_config(provider.role, &provider.id),
            paths.endpoint_config(consumer.role, &consumer.id)
        );
        assert_eq!(provider.role, Role::Provider);
        assert_eq!(consumer.role, Role::Consumer);
    }

    #[test]
    fn add_is_idempotent_for_one_endpoint() {
        let (temp, paths) = test_paths();
        let (controller, launchctl) = configured_controller(paths.clone(), temp.path());
        controller
            .add(Role::Provider, "provider-one", 15900)
            .unwrap();
        controller
            .add(Role::Provider, "provider-one", 15901)
            .unwrap();

        let plists: Vec<_> = fs::read_dir(&paths.launch_agents)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "plist")
            })
            .collect();
        assert_eq!(plists.len(), 1);
        let endpoint: EndpointConfig =
            read_json(&paths.endpoint_config(Role::Provider, "provider-one")).unwrap();
        assert_eq!(endpoint.local_address, "127.0.0.1:15901");
        let plist: plist::Value = plist::from_file(&plists[0]).unwrap();
        assert_eq!(
            plist.as_dictionary().unwrap()["Label"].as_string(),
            Some("chip-in-v2.spnagent.provider.provider-one")
        );
        assert!(launchctl.locked_call_count() >= 4);
    }

    #[test]
    fn remove_only_deletes_the_selected_endpoint() {
        let (temp, paths) = test_paths();
        let (controller, _) = configured_controller(paths.clone(), temp.path());
        controller.add(Role::Consumer, "first", 15900).unwrap();
        controller.add(Role::Consumer, "second", 15901).unwrap();

        controller.remove(Role::Consumer, "first").unwrap();

        assert!(!paths.plist(Role::Consumer, "first").exists());
        assert!(!paths.endpoint_config(Role::Consumer, "first").exists());
        assert!(paths.plist(Role::Consumer, "second").exists());
        assert!(paths.endpoint_config(Role::Consumer, "second").exists());
    }

    #[test]
    fn rejects_unsafe_home_paths_and_insecure_keys() {
        assert!(validate_home_path(Path::new("/tmp/home;touch")).is_err());
        assert!(validate_home_path(Path::new("relative/home")).is_err());
        let (_temp, paths) = test_paths();
        Controller::new(paths.clone(), false)
            .set_up("manager.example.invalid")
            .unwrap();
        let key = paths.certs.join("client.key");
        fs::write(&key, b"private material").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Controller::new(paths, false)
                .set_up("manager.example.invalid")
                .unwrap_err()
                .contains("0600")
        );
    }

    #[test]
    fn generates_consumer_bind_configuration() {
        let (_temp, paths) = test_paths();
        let plist = build_plist(
            Role::Consumer,
            &endpoint(Role::Consumer),
            Path::new("/opt/homebrew/bin/spnagent-consumer"),
            &paths,
        )
        .unwrap();
        let environment = plist.as_dictionary().unwrap()["EnvironmentVariables"]
            .as_dictionary()
            .unwrap();
        assert_eq!(
            environment["BIND_ADDRESS"].as_string(),
            Some("127.0.0.1:15900")
        );
        assert!(!environment.contains_key("FORWARD_ADDRESS"));
    }

    impl MockLaunchctl {
        fn locked_call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }
}
