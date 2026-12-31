# spnagent

SPN Agent is the edge component of the SPN (Service Provider Network). It
creates UDP-based QUIC tunnels to an SPN Hub and runs as either a service
provider, which exposes a local service, or a service consumer, which binds a
remote service to a local address.

## macOS

macOS releases support Intel (`x86_64-apple-darwin`) and Apple Silicon
(`aarch64-apple-darwin`).

Install the three binaries with Homebrew:

```bash
brew tap chip-in-v2/tap
brew install step spnagent
```

Initialize the per-user configuration, then issue or install the Manager
provided client credentials before registering a LaunchAgent:

```bash
spnagentctl set-up spn-manager.master-on.${ZONE}
spnagentctl provider add ${PROVIDER_ID} 192.0.2.10:15900
spnagentctl consumer add ${CONSUMER_ID} 15901
```

`set-up` does not retain tokens and does not call a Manager API because this
repository has no public Manager API contract. The initial Hub hostname is the
hostname passed to `set-up`. If Manager and Hub use different hostnames, update
the `hub_hostname` field in the configuration file before running `add`.
Existing Hub and trust settings are otherwise preserved when `set-up` is
rerun.

### Client certificate issuance

Obtain the one-time token, Step CA URL, root CA fingerprint, and provisioner
name from the SPN Manager. Bootstrap Step's per-user CA context once before
issuing credentials. Do not put the token in a committed file, shell script,
plist, or SPN Agent configuration.

```bash
step ca bootstrap \
  --ca-url "${CA_URL}" \
  --fingerprint "${ROOT_CA_FINGERPRINT}"

STEP_PATH="${STEPPATH:-$HOME/.step}"
CERT_ROOT="$HOME/Library/LaunchAgents/spnagent/certs"
PROVIDER_CERT_DIR="$CERT_ROOT/providers/${PROVIDER_ID}"
CONSUMER_CERT_DIR="$CERT_ROOT/consumers/${CONSUMER_ID}"
install -d -m 700 "$PROVIDER_CERT_DIR" "$CONSUMER_CERT_DIR"
install -m 600 "$STEP_PATH/certs/root_ca.crt" "$CERT_ROOT/hub-ca.crt"

read -r -s -p "Provider one-time token: " ONE_TIME_TOKEN; echo
step ca certificate \
  "${PROVIDER_ID}" \
  "$PROVIDER_CERT_DIR/client.crt" \
  "$PROVIDER_CERT_DIR/client.key" \
  --provisioner "${PROVISIONER}" \
  --token "${ONE_TIME_TOKEN}"
unset ONE_TIME_TOKEN

read -r -s -p "Consumer one-time token: " ONE_TIME_TOKEN; echo
step ca certificate \
  "${CONSUMER_ID}" \
  "$CONSUMER_CERT_DIR/client.crt" \
  "$CONSUMER_CERT_DIR/client.key" \
  --provisioner "${PROVISIONER}" \
  --token "${ONE_TIME_TOKEN}"
unset ONE_TIME_TOKEN
chmod 600 \
  "$PROVIDER_CERT_DIR/client.crt" "$PROVIDER_CERT_DIR/client.key" \
  "$CONSUMER_CERT_DIR/client.crt" "$CONSUMER_CERT_DIR/client.key"
```

Use the Manager-issued subject/identity for the provider or consumer. Keep the
certificate and private key untracked, and never paste a token into logs or
LaunchAgent plists. Tokens are one-time values and are not consumed or saved by
`spnagentctl`.

### Commands

```bash
spnagentctl --version
spnagentctl --help
spnagentctl set-up <SPN_MANAGER_HOSTNAME>
spnagentctl provider add <PROVIDER_ID> <HOST:PORT>
spnagentctl consumer add <CONSUMER_ID> <PORT_NUMBER>
spnagentctl provider remove <PROVIDER_ID>
spnagentctl consumer remove <CONSUMER_ID>
spnagentctl provider restart <PROVIDER_ID>
spnagentctl consumer restart <CONSUMER_ID>
spnagentctl provider status <PROVIDER_ID>
spnagentctl consumer status <CONSUMER_ID>
spnagentctl uninstall
```

All commands accept `--dry-run`. A dry run validates inputs and prints planned
output locations without writing files or invoking `launchctl`. Endpoint IDs start with an ASCII letter or digit and contain at most 128 ASCII
letters, digits, dots, underscores, and hyphens; `..` is rejected. Hostnames
must not include a URL scheme, path, or port.

Each role/ID has its own configuration, certificate directory, plist, and log
files, so multiple providers and consumers can run concurrently. `add` is
idempotent: it replaces the definition at the same ID. IDs are case-sensitive;
adding an ID that differs from an existing ID only by case is rejected to avoid
collisions on macOS filesystems. `remove` unloads and deletes only the selected
endpoint definition and plist; its certificates are retained. `uninstall`
removes only SPN Agent LaunchAgents and preserves all configuration and
certificates by default. To remove the managed user data explicitly:

```bash
spnagentctl uninstall --remove-data
```

LaunchAgents run for the logged-in user. They do not run while macOS is logged
out, and a sleeping Mac cannot maintain tunnels or provide VNC access. Use a
macOS power policy appropriate to the environment and review System Settings
for screen recording or screen sharing permissions before exposing VNC.

### Files and configuration

The managed paths are:

```text
~/Library/Application Support/spnagent/config.json
~/Library/Application Support/spnagent/providers/
~/Library/Application Support/spnagent/consumers/
~/Library/Application Support/spnagent/logs/
~/Library/LaunchAgents/spnagent/certs/hub-ca.crt
~/Library/LaunchAgents/spnagent/certs/providers/<PROVIDER_ID>/client.crt
~/Library/LaunchAgents/spnagent/certs/providers/<PROVIDER_ID>/client.key
~/Library/LaunchAgents/spnagent/certs/consumers/<CONSUMER_ID>/client.crt
~/Library/LaunchAgents/spnagent/certs/consumers/<CONSUMER_ID>/client.key
~/Library/LaunchAgents/chip-in-v2.spnagent.provider.<PROVIDER_ID>.plist
~/Library/LaunchAgents/chip-in-v2.spnagent.consumer.<CONSUMER_ID>.plist
```

Configuration directories are mode `0700`; JSON files and the private key are
mode `0600`. If
`~/Library/LaunchAgents/spnagent/config.json` exists from an older setup, it is
migrated when the new configuration does not yet exist.

The global `config.json` schema is:

```json
{
  "version": 1,
  "manager_hostname": "spn-manager.example",
  "hub_hostname": "spnhub.example",
  "hub_port": 4433,
  "trust_certificate": "/Users/example/Library/LaunchAgents/spnagent/certs/hub-ca.crt"
}
```

Provider and consumer JSON files include the `id`, `role`, `local_address`,
`client_certificate`, and `client_key` fields. The client certificate and key
are always derived from the role-specific ID directory. The `role` is
`provider` or `consumer`, and the local address is always bound/forwarded
for consumers through `127.0.0.1` at the port given to `add`. Providers use
the `HOST:PORT` address given to `add` as their remote service target.

The generated plist contains only safe values and certificate **paths**. It
does not contain private-key contents or one-time tokens. The environment
passed to the existing agent binaries is:

| Variable | Meaning |
| --- | --- |
| `SPN_HUB_HOSTNAME` | Hub hostname |
| `SPN_HUB_PORT` | Hub UDP port, initially `4433` |
| `SPN_AGENT_TRUST_CERTIFICATE_ROOT` | Hub CA PEM path |
| `SPN_AGENT_CLIENT_CERTIFICATE` | Client certificate PEM path |
| `SPN_AGENT_CLIENT_CERTIFICATE_KEY` | Client private-key PEM path |
| `FORWARD_ADDRESS` | Provider local target (`127.0.0.1:<port>`) |
| `BIND_ADDRESS` | Consumer local bind (`127.0.0.1:<port>`) |
| `RUST_LOG` | Agent log level (`info`) |

TLS verification is always enabled. `spnagentctl` rejects permissive private
keys and files or directories owned by another user.

### Upgrades

Upgrade with Homebrew:

```bash
brew update
brew upgrade spnagent
```

Homebrew installs immutable versioned archives named:

```text
spnagent-vMAJOR.MINOR.PATCH-aarch64-apple-darwin.tar.gz
spnagent-vMAJOR.MINOR.PATCH-x86_64-apple-darwin.tar.gz
```

`checksums.txt` in the versioned GitHub Release contains each archive's
SHA-256. The macOS formula must consume a versioned release, not the rolling
`latest` release. `spnagentctl --version` reports the crate version and must
match the release tag without its `v` prefix.

Versions are managed by `[package].version` in `Cargo.toml`. The first stable
release version is `1.0.1`; pull requests use the next patch prerelease in
SemVer form, for example `1.0.2-rc.0`. For a pull request from this repository,
the `Release Pull Request Candidate` workflow validates that form and publishes
`v1.0.2-rc.0` as a GitHub prerelease with architecture archives and
`checksums.txt`. Increment the final `rc.N` component and push again to replace
the matching RC tag/assets. After merge, remove the `-rc.N` suffix to prepare
the `v1.0.2` stable release. Draft pull requests do not publish release candidates.

After an upgrade, rerun `provider restart` or `consumer restart` for each
registered endpoint if `launchctl` did not restart it during the formula
upgrade. `restart` rebuilds and reloads the plist so it points to the current
Homebrew binary rather than retaining an old Cellar path.

## Linux and containers

The existing Linux `consumer` and `provider` binaries remain available from
the rolling Linux release. Container distribution continues to provide:

- `provider`: scratch-based provider image.
- `consumer`: scratch-based single-consumer image.
- `multi-consumer`: supervisord-managed image that watches ConfigMap updates.

The `consumer` and `provider` binaries accept:

- `SPN_HUB_HOSTNAME`
- `SPN_HUB_PORT`
- `SPN_AGENT_TRUST_CERTIFICATE_ROOT`
- `SPN_AGENT_CLIENT_CERTIFICATE`
- `SPN_AGENT_CLIENT_CERTIFICATE_KEY`
- `FORWARD_ADDRESS` for providers
- `BIND_ADDRESS` for consumers

## Signing and notarization

macOS Release artifacts are currently unsigned and not notarized. Apple
Developer credentials are not part of this repository. Do not commit `.p12`
files, signing passwords, or App Store Connect keys. The Release workflow
deliberately tests and packages without signing. Do not bypass Gatekeeper;
use signed/notarized future releases for managed deployments.

## Related repositories

- Homebrew formula: https://github.com/chip-in-v2/homebrew-tap
- VNC and tenant examples: https://github.com/chip-in-v2/ztnaas-vke

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --release
```

CI builds and verifies both macOS architectures. Manual macOS LaunchAgent
validation is intentionally not started in CI. For release verification, use
the documented commands with a temporary HOME and valid local certificates;
do not use `example.invalid` for a real connection attempt.
