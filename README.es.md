<div align="center">

# 🦀 Rusty Hosts

**App de menubar/bandeja para macOS, Linux y Windows que detecta tus servidores de desarrollo locales y les asigna un dominio con HTTPS válido.**

<sub>🇪🇸 Español · [🇬🇧 English](README.md)</sub>

</div>

---

## 📖 Overview

Rusty Hosts vigila los puertos HTTP que se abren en tu máquina (`80`, `3000`, `5173`, `8000`, `8080`…), toma el nombre de la carpeta donde corre el proceso y te ofrece publicarlo como un dominio local. Si tu proyecto vive en una carpeta `mi.utem` y corre en `0.0.0.0:8000`, puedes abrirlo en `https://mi.utem.dev` con certificado de confianza, sin tocar `/etc/hosts` ni configurar un nginx.

El dominio existe solo mientras el puerto esté activo: cuando el servidor se cierra, el host se elimina. El TLD (`.dev` por defecto) se puede cambiar desde la configuración.

Está escrito en Rust: `tao` + `wry` para la UI nativa, `tray-icon` para el menubar, y `tokio` + `rustls` para el DNS local y el proxy TLS.

---

## ✨ Features

- **Detección automática** — Cada 2 s lista los puertos TCP en escucha (`lsof`), confirma que hablan HTTP y descarta bases de datos conocidas y procesos del sistema.
- **Nombre por carpeta** — El host se deriva del directorio de trabajo del proceso (`mi.utem` → `mi.utem.dev`).
- **Popup flotante** — Aparece sobre todas las apps y Spaces con tres acciones: abrir en `https://<proyecto>.<tld>`, abrir con una URL personalizada, o no volver a preguntar por ese proyecto.
- **HTTPS real** — Una CA local genera un certificado por host al vuelo (SNI) y se confía en el llavero del usuario.
- **Compatible con WebSockets/HMR** — El proxy copia bytes tras terminar TLS, sin parsear HTTP.
- **DNS que no rompe internet** — Solo responde los hosts activos; el resto se reenvía al DNS del sistema, así los `.dev` reales siguen funcionando.
- **Menú de estado** — Lista los hosts activos (clic para abrirlos) y da acceso a la configuración (TLD y proyectos ignorados).

---

## 🛠 Tech Stack

| Capa | Tecnología |
|------|-----------|
| Lenguaje | Rust (edición 2024) |
| Menubar / ventanas | `tray-icon`, `tao`, `wry` (WebView para el popup y la configuración) |
| Red | `tokio`, `tokio-rustls` / `rustls` (backend `ring`) |
| Certificados | `rcgen` |
| Plataforma | macOS, Linux (X11/Wayland, systemd-resolved), Windows 10/11 |

---

## 📋 Requirements

- **macOS**, **Linux** con systemd-resolved (ver [Linux](#-linux)) o **Windows 10/11** (ver [Windows](#-windows))
- **Rust** con soporte para edición 2024 (1.85 o superior) — [rustup.rs](https://rustup.rs)
- **Git**
- El puerto **443** libre (si lo usa nginx, Docker u otro, el proxy no arranca y se avisa con una notificación)

---

## 🚀 Getting Started

### 1. Clonar el repositorio

```bash
git clone https://github.com/Im-Fran/rusty-hosts.git
cd rusty-hosts
```

### 2. Ejecutar

```bash
cargo run --release
```

El ícono aparece en el menubar y la app queda corriendo sin ícono en el Dock. No requiere variables de entorno.

Para dejarla en segundo plano, desvinculada de la terminal:

```bash
cargo bg                                   # alias de: cargo run --release -- --background
./target/release/rusty-hosts --background  # o el binario ya compilado
```

Para instalar el comando en `~/.local/bin` (verifica que esté en tu `PATH`):

```bash
cargo install-local   # alias de: cargo run --release -- --install
rusty-hosts --background
```

No permite una segunda instancia. Se gestiona con:

```bash
rusty-hosts stop      # detiene la instancia en segundo plano (borra los /etc/resolver que creó)
rusty-hosts enable    # inicio automático al iniciar sesión (LaunchAgent en ~/Library/LaunchAgents)
rusty-hosts disable   # quita el inicio automático
```

También puedes usar **Salir** en el menubar. (`cargo run --release --background` tal cual no funciona: cargo exige el `--` antes de los flags del programa, de ahí el alias.)

### 3. Primer host

Levanta cualquier servidor HTTP desde una carpeta con el nombre de tu proyecto y acepta el popup. La primera vez, macOS te pedirá:

1. **Contraseña de administrador**, una vez por TLD, para crear `/etc/resolver/<tld>` (apunta ese TLD al DNS local en `127.0.0.1:5391`).
2. **Autorización para confiar la CA** (`~/Library/Application Support/rusty-hosts/ca.pem`) en tu llavero de usuario.

> Firefox usa su propio almacén de certificados: importa `ca.pem` manualmente si lo usas.

La CA local tiene restricciones de nombre: solo puede firmar tu TLD configurado más `.test` y `.localhost`, así que una clave filtrada no sirve para suplantar sitios públicos. Cambiar el TLD en la configuración regenera la CA y se te pedirá confiar en ella otra vez. Al iniciar, se elimina la configuración DNS que haya dejado un cierre brusco anterior (apuntaría a un DNS que no está corriendo); eso puede mostrar un aviso extra de contraseña/UAC.

Las URL personalizadas se limitan a tu TLD configurado más los reservados `.test` y `.localhost`, para no secuestrar nunca un TLD público. Al salir, la app elimina los `/etc/resolver/<tld>` que creó (otra petición de contraseña); si no, ese TLD apuntaría a un DNS que ya no corre.

---

## 🐧 Linux

Funciona en Linux de escritorio con **systemd-resolved** (Ubuntu, Debian, Fedora, Arch con resolved activo…), en X11 o Wayland.

Dependencias de compilación (Debian/Ubuntu; usa los equivalentes en otras distros):

```bash
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev
```

Herramientas en ejecución: `polkit` (`pkexec`, para los pasos con privilegios), `iproute2` (`ss`), `libnss3-tools` (`certutil`, para que Chrome/Chromium/Firefox confíen en la CA) y, opcional, `libnotify` (`notify-send`).

| | macOS | Linux |
|---|---|---|
| Detección de puertos | `lsof` | `ss` + `/proc` |
| TLD → DNS local | `/etc/resolver/<tld>` | `resolvectl` sobre el enlace `lo` (dominio de enrutamiento `~<tld>`, solo en runtime) |
| Confianza de la CA | llavero de login | almacén del sistema (`update-ca-certificates` / `update-ca-trust`) + bases NSS |
| Puerto 443 | permitido en `0.0.0.0` | `setcap cap_net_bind_service` sobre el binario, una vez vía polkit |
| Inicio automático (`enable`) | LaunchAgent | `~/.config/autostart/rusty-hosts.desktop` |

Notas:

- Reemplazar el binario (recompilar o `cargo install-local`) le quita la capacidad, así que el aviso de `setcap` vuelve a aparecer en el siguiente inicio.
- GNOME necesita la extensión *AppIndicator* para mostrar el ícono de bandeja.
- En Wayland el compositor decide dónde va el popup; usa `GDK_BACKEND=x11` para colocarlo exacto sobre otras ventanas.

---

## 🪟 Windows

Windows 10/11 con el **runtime de WebView2** (viene preinstalado en sistemas actuales) y la toolchain MSVC de Rust.

| | Windows |
|---|---|
| Detección de puertos | `netstat -ano` (independiente del idioma) + directorio de trabajo del proceso vía `sysinfo` |
| TLD → DNS local | Una regla **NRPT** (`Add-DnsClientNrptRule`) que manda `.<tld>` al DNS local, que escucha en `127.0.0.1:53` (NRPT no permite indicar puerto) — un aviso de UAC por TLD |
| Confianza de la CA | Almacén `Root` del usuario con `certutil -user -addstore` (Windows muestra su propia confirmación) |
| Puerto 443 | No requiere permisos especiales |
| Instalar (`--install`) | `%LOCALAPPDATA%\Programs\rusty-hosts\rusty-hosts.exe` (agrégalo al `PATH`) |
| Inicio automático (`enable`) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |

Notas:

- Chrome y Edge usan el almacén de certificados de Windows; Firefox tiene el suyo, así que importa `ca.pem` ahí a mano.
- Si algo ya usa el puerto 53 o 443 (Docker Desktop, IIS/`http.sys`…), el DNS o el proxy no arranca y se avisa con una notificación.
- `rusty-hosts stop` también elimina las reglas NRPT (aviso de UAC). Mata el proceso a la fuerza, así que **Salir** desde la bandeja es la opción ordenada.
- Si lo lanzas desde una terminal, la app suelta la consola al arrancar; usa `rusty-hosts --background` para recuperar el prompt.

---

## 🏗 Building for Production

```bash
cargo build --release
```

El binario queda en `target/release/rusty-hosts`.

Para correr los tests (DNS, parsing de `lsof`, validación de hosts y un test extremo a extremo del proxy TLS con `curl`, que necesita el puerto 443 libre):

```bash
cargo test
```

---

## ⚙️ Configuration

Desde el ícono del menubar/bandeja → **Configuración…**:

| Opción | Default | Descripción |
|--------|---------|-------------|
| TLD | `dev` | Sufijo de los dominios generados (`<proyecto>.<tld>`). Los hosts activos conservan su dominio hasta que se cierra el puerto. |
| Proyectos ignorados | ninguno | Proyectos marcados con "No volver a preguntar"; se pueden volver a habilitar desde aquí. |

La configuración se guarda en `~/Library/Application Support/rusty-hosts/config.json` (macOS), `~/.config/rusty-hosts/config.json` (Linux) o `%APPDATA%\rusty-hosts\config.json` (Windows), junto a la CA local (`ca.pem`, `ca-key.pem`).

---

## 🧩 Cómo funciona

```
navegador ──DNS──▶ 127.0.0.1:5391 (host activo → 127.0.0.1, otros → DNS real)
navegador ──TLS──▶ :443 (certificado por SNI firmado por la CA local) ──TCP──▶ puerto del proyecto
```

El proxy escucha en `0.0.0.0:443` porque macOS no permite puertos privilegiados en `127.0.0.1` sin root; las conexiones que no vienen de loopback se descartan.

---

## 📄 License

This project is licensed under the **GNU General Public License v3.0** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
Made with ☕ by <a href="https://franciscosolis.cl">Fran</a>
</div>
