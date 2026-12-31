# tsubasa-webui

Lightweight local WebUI control panel for managing `yamabiko` (tsubasa v314.03) sidecar instances on KernelSU + Surfing Android devices.

- Written in pure Go standard library with embedded static frontend assets (no external CDN, no third-party Go modules).
- Compiles to a single stripped `linux/arm64` static binary (~7 MB on disk, ~6–11 MB RSS at runtime).
- Does **not** contain or overwrite any node credentials, `yamabiko-*.toml`, or Surfing `config.yaml`.

## Features

- **Status & Telemetry**: Live state (`running` / `waiting` / `error` / `stopped`), session encryption flag, RTT / min RTT, loss%, estimated bandwidth, FEC recovery counts, max wire / drop window, live throughput rates with SVG sparkline, multipath `paths[]` matrix, active flows drawer, and log viewer.
- **Switches & Lifecycle**: Per-node start/stop toggle and restart button, concurrent batch Start All / Restart All / Stop All, plus boot autostart toggles (`webui.env`) and `GOMEMLIMIT` preset editor (`sidecar.env`).
- **Resource Footprint**: Pure `/proc` monitoring (no `ps`/`top` needed) for RSS/VmSize, `GOMEMLIMIT` progress bar, CPU%, cumulative CPU time, FD count, thread count, uptime, UID:GID, panel self-footprint, and host free RAM/loadavg.
- **Safe Config Editor**: 4-tab settings drawer with `transport` / `look` / `obfs` interlocking and FEC/CC symmetry reminders. Applies live over Unix Socket when running, or validates offline with `yamabiko -check` before backing up (`.bak.webui`) and atomically replacing while preserving `0600` mode, ownership, and existing PSK.
- **Hide-IP Privacy Mode**: Enabled by default. Masks public IPv4/IPv6 across cards, errors, flows, and logs (keeps `127.0.0.1` and tunnel `10.9.x.x` readable) and blurs the `exits` editor until focused.

## Security Model

- Listens on `127.0.0.1:19300` by default.
- Host allowlist blocks DNS rebinding attacks.
- Per-process random 32-byte CSRF token (`X-Tsubasa-CSRF`) plus `Origin` and `Sec-Fetch-Site` validation on all state-changing endpoints.
- Strict node ID whitelist; no shell string interpolation (`sh -c`).
- Plaintext `password` is never returned by config or log APIs.

## Install / Upgrade (KernelSU Root)

Download the latest release zip from GitHub Releases:

```sh
su -c '
  cd /data/local/tmp &&
  curl -fSL -o tsubasa-webui-v1.0.1.zip https://github.com/TizenryA/tsubasa-webui/releases/download/v1.0.1/tsubasa-webui-v1.0.1.zip &&
  rm -rf tsubasa-webui-v1.0.1 &&
  unzip -q tsubasa-webui-v1.0.1.zip &&
  sh tsubasa-webui-v1.0.1/scripts/install-webui.sh &&
  rm -rf tsubasa-webui-v1.0.1 tsubasa-webui-v1.0.1.zip
'
```

Open `http://127.0.0.1:19300` in your phone browser (you can add it to the Home Screen).

## Build from Source

Requires Go 1.24+ and Node.js (optional, for `node --check`):

```sh
sh scripts/build-release.sh v1.0.1
```

To run the optional integration test against a real `yamabiko` binary:

```sh
YAMABIKO_BIN=/path/to/yamabiko go test -v -race ./...
```

## Management & Uninstall

```sh
su -c '/data/adb/box_bll/scripts/tsubasa-webui.sh status'
su -c '/data/adb/box_bll/scripts/tsubasa-webui.sh restart'
su -c '/data/adb/box_bll/scripts/tsubasa-webui.sh logs 80'

# Remove WebUI only (keeps yamabiko sidecars and configs intact)
su -c 'sh /data/local/tmp/tsubasa-webui-v1.0.1/scripts/uninstall-webui.sh'
```

## License

MIT — see [LICENSE](LICENSE).
