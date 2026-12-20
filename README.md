<div align="center">

# 🦀 Rusty Hosts

**A macOS, Linux and Windows menubar/tray app that detects your local dev servers and gives them a domain with valid HTTPS.**

<sub>🇬🇧 English · [🇪🇸 Español](README.es.md)</sub>

</div>

---

## 📖 Overview

Rusty Hosts watches the HTTP ports that open on your machine (`80`, `3000`, `5173`, `8000`, `8080`…), takes the name of the folder the process runs in, and offers to publish it as a local domain. If your project lives in a folder called `mi.utem` and runs on `0.0.0.0:8000`, you can open it at `https://mi.utem.dev` with a trusted certificate — no `/etc/hosts` editing and no nginx setup.

The domain only exists while the port is active: when the server shuts down, the host is removed. The TLD (`.dev` by default) can be changed from the settings.

It is written in Rust: `tao` + `wry` for the native UI, `tray-icon` for the menubar, and `tokio` + `rustls` for the local DNS and the TLS proxy.

---

## ✨ Features

- **Automatic detection** — Every 2 s it lists the listening TCP ports (`lsof`), confirms they speak HTTP, and skips well-known databases and system processes.
- **Folder-based naming** — The host is derived from the process working directory (`mi.utem` → `mi.utem.dev`).
- **Floating popup** — Shows above all apps and Spaces with three actions: open `https://<project>.<tld>`, open with a custom URL, or never ask again for that project.
- **Real HTTPS** — A local CA issues a certificate per host on the fly (SNI) and is trusted in the user keychain.
- **WebSocket/HMR friendly** — The proxy copies bytes after terminating TLS, without parsing HTTP.
- **DNS that doesn't break the internet** — It only answers active hosts; everything else is forwarded to the system DNS, so real `.dev` sites keep working.
- **Status menu** — Lists active hosts (click to open them) and gives access to settings (TLD and ignored projects).

---

## 🛠 Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Rust (2024 edition) |
| Menubar / windows | `tray-icon`, `tao`, `wry` (WebView for the popup and settings) |
| Networking | `tokio`, `tokio-rustls` / `rustls` (`ring` backend) |
| Certificates | `rcgen` |
| Platform | macOS, Linux (X11/Wayland, systemd-resolved), Windows 10/11 |

---

## 📋 Requirements

- **macOS**, **Linux** with systemd-resolved (see [Linux](#-linux)) or **Windows 10/11** (see [Windows](#-windows))
- **Rust** with 2024 edition support (1.85 or newer) — [rustup.rs](https://rustup.rs)
- **Git**
- Port **443** free (if nginx, Docker or something else uses it, the proxy won't start and a notification is shown)

---

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/Im-Fran/rusty-hosts.git
cd rusty-hosts
```

### 2. Run

```bash
cargo run --release
```

The icon shows up in the menubar and the app keeps running without a Dock icon. No environment variables are required.

To keep it running in the background, detached from the terminal:

```bash
cargo bg                                   # alias for: cargo run --release -- --background
./target/release/rusty-hosts --background  # or run the built binary directly
```

To install the command in `~/.local/bin` (make sure it's on your `PATH`):

```bash
cargo install-local   # alias for: cargo run --release -- --install
rusty-hosts --background
```

It refuses to start a second instance. Manage it with:

```bash
rusty-hosts stop      # stop the background instance (removes the /etc/resolver files it created)
rusty-hosts enable    # start automatically at login (LaunchAgent in ~/Library/LaunchAgents)
rusty-hosts disable   # remove the autostart
```

You can also use **Quit** in the menubar. (`cargo run --release --background` doesn't work as such: cargo needs the `--` before program flags, hence the alias.)

### 3. Your first host

Start any HTTP server from a folder named after your project and accept the popup. The first time, macOS will ask for:

1. **An administrator password**, once per TLD, to create `/etc/resolver/<tld>` (it points that TLD to the local DNS at `127.0.0.1:5391`).
2. **Authorization to trust the CA** (`~/Library/Application Support/rusty-hosts/ca.pem`) in your user keychain.

> Firefox uses its own certificate store: import `ca.pem` manually if you use it.

The local CA is name-constrained: it can only sign your configured TLD plus `.test` and `.localhost`, so a leaked key can't impersonate public sites. Changing the TLD in settings regenerates the CA, and you'll be asked to trust it again. On start, any DNS configuration left by a previous unclean exit is removed (it would point to a DNS server that isn't running); that may show one extra password/UAC prompt.

Custom URLs are limited to your configured TLD plus the reserved `.test` and `.localhost`, so a public TLD can never be hijacked. On quit, the app removes the `/etc/resolver/<tld>` files it created (one more admin prompt); otherwise that TLD would point to a DNS server that is no longer running.

---

## 🐧 Linux

Works on desktop Linux that uses **systemd-resolved** (Ubuntu, Debian, Fedora, Arch with resolved enabled…), on X11 or Wayland.

Build dependencies (Debian/Ubuntu; use the equivalents on other distros):

```bash
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev
```

Runtime tools: `polkit` (`pkexec`, for the privileged steps), `iproute2` (`ss`), `libnss3-tools` (`certutil`, so Chrome/Chromium/Firefox trust the CA) and optionally `libnotify` (`notify-send`).

| | macOS | Linux |
|---|---|---|
| Port detection | `lsof` | `ss` + `/proc` |
| TLD → local DNS | `/etc/resolver/<tld>` | `resolvectl` on the `lo` link (`~<tld>` routing domain, runtime only) |
| CA trust | login keychain | system store (`update-ca-certificates` / `update-ca-trust`) + NSS databases |
| Port 443 | allowed on `0.0.0.0` | `setcap cap_net_bind_service` on the binary, asked once via polkit |
| Autostart (`enable`) | LaunchAgent | `~/.config/autostart/rusty-hosts.desktop` |

Notes:

- Replacing the binary (a rebuild or `cargo install-local`) drops its capability, so the `setcap` prompt appears again on the next start.
- GNOME needs the *AppIndicator* extension to show the tray icon.
- On Wayland the compositor decides where the popup goes; run with `GDK_BACKEND=x11` for exact placement above other windows.

---

## 🪟 Windows

Windows 10/11 with the **WebView2 runtime** (preinstalled on current systems) and the Rust MSVC toolchain.

| | Windows |
|---|---|
| Port detection | `netstat -ano` (locale-independent) + the process working directory via `sysinfo` |
| TLD → local DNS | A **NRPT** rule (`Add-DnsClientNrptRule`) pointing `.<tld>` to the local DNS, which listens on `127.0.0.1:53` (NRPT can't set a port) — one UAC prompt per TLD |
| CA trust | Current-user `Root` store via `certutil -user -addstore` (Windows shows its own confirmation) |
| Port 443 | No special permission needed |
| Install (`--install`) | `%LOCALAPPDATA%\Programs\rusty-hosts\rusty-hosts.exe` (add it to your `PATH`) |
| Autostart (`enable`) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |

Notes:

- Chrome and Edge use the Windows certificate store; Firefox has its own store, so import `ca.pem` there manually.
- If something else already uses port 53 or 443 (Docker Desktop, IIS/`http.sys`…), the DNS or proxy won't start and a notification is shown.
- `rusty-hosts stop` also removes the NRPT rules (UAC prompt). It force-kills the process, so `Quit` from the tray is the graceful option.
- Started from a terminal, the app releases the console after launch; use `rusty-hosts --background` to get your prompt back.

---

## 🏗 Building for Production

```bash
cargo build --release
```

The binary ends up in `target/release/rusty-hosts`.

To run the tests (DNS, `lsof` parsing, host validation, and an end-to-end test of the TLS proxy using `curl`, which needs port 443 free):

```bash
cargo test
```

---

## ⚙️ Configuration

From the menubar/tray icon → **Configuración…** (Settings):

| Option | Default | Description |
|--------|---------|-------------|
| TLD | `dev` | Suffix of the generated domains (`<project>.<tld>`). Active hosts keep their domain until the port closes. |
| Ignored projects | none | Projects marked "Don't ask again"; they can be re-enabled from here. |

Settings are stored in `~/Library/Application Support/rusty-hosts/config.json` (macOS), `~/.config/rusty-hosts/config.json` (Linux) or `%APPDATA%\rusty-hosts\config.json` (Windows), next to the local CA (`ca.pem`, `ca-key.pem`).

---

## 🧩 How it works

```
browser ──DNS──▶ 127.0.0.1:5391 (active host → 127.0.0.1, others → real DNS)
browser ──TLS──▶ :443 (per-SNI certificate signed by the local CA) ──TCP──▶ project port
```

The proxy listens on `0.0.0.0:443` because macOS doesn't allow privileged ports on `127.0.0.1` without root; connections that don't come from loopback are dropped.

---

## 📄 License

This project is licensed under the **GNU General Public License v3.0** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
Made with ☕ by <a href="https://franciscosolis.cl">Fran</a>
</div>
