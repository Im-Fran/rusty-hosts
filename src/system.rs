//! Integración con el sistema operativo. Lo común está aquí; DNS por TLD, confianza de la CA,
//! escalado de privilegios e inicio automático viven en `imp` (uno por plataforma).
use std::path::{Path, PathBuf};
use std::process::Command;

/// `Command` que en Windows no abre una ventana de consola (la app es de subsistema gráfico).
pub fn cmd(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

/// Base64 estándar (para `-EncodedCommand` de PowerShell).
#[cfg_attr(not(windows), allow(dead_code))]
fn b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg_attr(windows, allow(dead_code))]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub fn open_url(url: &str) {
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(target_os = "linux")]
    let opener = "xdg-open";
    #[cfg(unix)]
    let _ = cmd(opener).arg(url).spawn();
    // La URL solo contiene [a-z0-9.-] (ver config::clean_host).
    #[cfg(windows)]
    let _ = cmd("cmd").args(["/C", "start", "", url]).spawn();
}

pub fn notify(msg: &str) {
    eprintln!("{msg}");
    #[cfg(target_os = "macos")]
    {
        let m = msg.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = Command::new("osascript").args(["-e", &format!("display notification \"{m}\" with title \"Rusty Hosts\"")]).spawn();
    }
    #[cfg(target_os = "linux")]
    let _ = Command::new("notify-send").args(["Rusty Hosts", msg]).spawn();
    #[cfg(windows)]
    {
        // El texto viaja por variable de entorno: nada se interpola en el script.
        let script = "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $n = New-Object System.Windows.Forms.NotifyIcon; \
            $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; \
            $n.ShowBalloonTip(6000, 'Rusty Hosts', $env:RH_MSG, 'Info'); Start-Sleep 7; $n.Dispose()";
        let _ = cmd("powershell").args(["-NoProfile", "-Command", script]).env("RH_MSG", msg).spawn();
    }
}

/// Ejecuta PowerShell y devuelve su salida estándar si terminó bien.
#[cfg(windows)]
pub fn powershell(script: &str) -> Option<String> {
    let o = cmd("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).to_string())
}

/// Marca de "CA ya confiada" (Linux y Windows): vale mientras sea más nueva que `ca.pem`.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn trust_marker_fresh() -> bool {
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    mtime(&crate::config::dir().join("ca-trusted")).zip(mtime(&crate::net::ca_path())).is_some_and(|(m, c)| m >= c)
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn mark_trusted() -> Result<(), String> {
    std::fs::write(crate::config::dir().join("ca-trusted"), "").map_err(|e| e.to_string())
}

pub use imp::*;

// ===================================================================================== macOS
#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    /// Ejecuta un comando shell con privilegios de admin (diálogo nativo de macOS).
    fn admin(cmd: &str) -> Result<(), String> {
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let o = Command::new("osascript").args(["-e", &script]).output().map_err(|e| e.to_string())?;
        o.status.success().then_some(()).ok_or_else(|| String::from_utf8_lossy(&o.stderr).trim().to_string())
    }

    fn resolver_content() -> String {
        format!("nameserver 127.0.0.1\nport {}\n", crate::net::DNS_PORT)
    }

    /// TLDs cuyo /etc/resolver/<tld> es nuestro (contenido idéntico).
    pub fn our_resolvers() -> Vec<String> {
        std::fs::read_dir("/etc/resolver")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| std::fs::read_to_string(e.path()).is_ok_and(|c| c == resolver_content()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    /// Borra los /etc/resolver que creamos: sin la app, ese DNS no existe y el TLD dejaría de resolver.
    pub fn remove_resolvers(tlds: &[String]) {
        let paths: Vec<String> = tlds
            .iter()
            .filter(|t| crate::config::valid_tld(t))
            .map(|t| format!("/etc/resolver/{t}"))
            .filter(|p| std::fs::read_to_string(p).is_ok_and(|c| c == resolver_content()))
            .map(|p| sh_quote(&p))
            .collect();
        if !paths.is_empty() {
            let _ = admin(&format!("rm -f {}", paths.join(" ")));
        }
    }

    /// Crea /etc/resolver/<tld> para que macOS pregunte a nuestro DNS por ese TLD (pide contraseña una vez por TLD).
    pub fn ensure_resolver(tld: &str) -> Result<(), String> {
        if !crate::config::valid_tld(tld) {
            return Err(format!("TLD inválido: {tld}"));
        }
        let path = format!("/etc/resolver/{tld}");
        let want = resolver_content();
        if std::fs::read_to_string(&path).is_ok_and(|c| c == want) {
            return Ok(());
        }
        admin(&format!("mkdir -p /etc/resolver && printf {} > {}", sh_quote(&want), sh_quote(&path)))
    }

    /// Confía la CA local en el llavero del usuario (macOS pide autorización una vez).
    pub fn ensure_ca_trusted() -> Result<(), String> {
        let ca = crate::net::ca_path().to_string_lossy().to_string();
        let trusted = Command::new("security").args(["verify-cert", "-c", &ca, "-p", "ssl"]).output().is_ok_and(|o| o.status.success());
        if trusted {
            return Ok(());
        }
        let kc = format!("{}/Library/Keychains/login.keychain-db", std::env::var("HOME").unwrap_or_default());
        // Si había una CA anterior (p. ej. al cambiar de TLD), se retira para que solo quede la vigente.
        for _ in 0..5 {
            let gone = Command::new("security").args(["delete-certificate", "-c", "Rusty Hosts Local CA", "-t", &kc]).output();
            if !gone.is_ok_and(|o| o.status.success()) {
                break;
            }
        }
        let o = Command::new("security").args(["add-trusted-cert", "-r", "trustRoot", "-k", &kc, &ca]).output().map_err(|e| e.to_string())?;
        o.status.success().then_some(()).ok_or_else(|| String::from_utf8_lossy(&o.stderr).trim().to_string())
    }

    /// LaunchAgent que inicia la app al iniciar sesión.
    pub fn set_autostart(on: bool, exe: &Path) -> Result<PathBuf, String> {
        let home = std::env::var("HOME").map_err(|e| e.to_string())?;
        let plist = Path::new(&home).join("Library/LaunchAgents/com.im-fran.rusty-hosts.plist");
        if !on {
            let _ = std::fs::remove_file(&plist);
            return Ok(plist);
        }
        let exe = exe.to_string_lossy().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.im-fran.rusty-hosts</string>
<key>ProgramArguments</key><array><string>{exe}</string></array>
<key>RunAtLoad</key><true/>
<key>LimitLoadToSessionType</key><string>Aqua</string>
</dict></plist>
"#
        );
        std::fs::create_dir_all(plist.parent().unwrap())
            .and_then(|_| std::fs::write(&plist, xml))
            .map_err(|e| format!("{}: {e}", plist.display()))?;
        Ok(plist)
    }
}

// ===================================================================================== Linux
#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    /// Ejecuta un comando shell como root con polkit (diálogo gráfico de contraseña).
    pub(crate) fn admin(cmd: &str) -> Result<(), String> {
        let o = Command::new("pkexec")
            .args(["sh", "-c", cmd])
            .output()
            .map_err(|e| format!("pkexec no disponible (instala polkit): {e}"))?;
        o.status.success().then_some(()).ok_or_else(|| {
            let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if e.is_empty() { "autorización cancelada".into() } else { e }
        })
    }

    const DNS_ADDR: &str = "127.0.0.1:5391"; // = net::DNS_PORT

    fn resolvectl(args: &[&str]) -> Option<String> {
        let o = Command::new("resolvectl").args(args).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).to_string())
    }

    /// TLDs que systemd-resolved enruta a nuestro DNS por el enlace `lo` (`~tld`).
    pub fn our_resolvers() -> Vec<String> {
        if !resolvectl(&["dns", "lo"]).unwrap_or_default().contains(DNS_ADDR) {
            return vec![];
        }
        resolvectl(&["domain", "lo"])
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|d| d.strip_prefix('~').map(String::from))
            .collect()
    }

    /// Quita la configuración del enlace `lo`: sin la app, ese DNS no existe y el TLD dejaría de resolver.
    pub fn remove_resolvers(tlds: &[String]) {
        if !tlds.is_empty() {
            let _ = admin("resolvectl revert lo");
        }
    }

    /// Enruta `~<tld>` hacia nuestro DNS con systemd-resolved (runtime; se reaplica si se pierde).
    pub fn ensure_resolver(tld: &str) -> Result<(), String> {
        if !crate::config::valid_tld(tld) {
            return Err(format!("TLD inválido: {tld}"));
        }
        if resolvectl(&["--version"]).is_none() {
            return Err("se requiere systemd-resolved (resolvectl)".into());
        }
        let mut tlds = our_resolvers();
        if tlds.iter().any(|t| t == tld) {
            return Ok(());
        }
        tlds.push(tld.to_string());
        let domains: Vec<String> = tlds.iter().map(|t| format!("~{t}")).collect();
        admin(&format!(
            "resolvectl dns lo {DNS_ADDR} && resolvectl domain lo {} && resolvectl default-route lo no",
            domains.join(" ")
        ))
    }

    /// Directorios NSS (Chrome/Chromium/Firefox) donde importar la CA sin root.
    fn nss_dirs() -> Vec<PathBuf> {
        let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
        let mut dirs = vec![home.join(".pki/nssdb")];
        for base in [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"] {
            for e in std::fs::read_dir(home.join(base)).into_iter().flatten().flatten() {
                if e.path().join("cert9.db").exists() {
                    dirs.push(e.path());
                }
            }
        }
        dirs
    }

    fn import_nss(ca: &Path) {
        for dir in nss_dirs() {
            let db = format!("sql:{}", dir.display());
            if !dir.join("cert9.db").exists() {
                let _ = std::fs::create_dir_all(&dir);
                let _ = Command::new("certutil").args(["-d", &db, "-N", "--empty-password"]).output();
            }
            let _ = Command::new("certutil").args(["-d", &db, "-D", "-n", "Rusty Hosts Local CA"]).output(); // CA anterior
            let _ = Command::new("certutil")
                .args(["-d", &db, "-A", "-t", "C,,", "-n", "Rusty Hosts Local CA", "-i"])
                .arg(ca)
                .output();
        }
    }

    /// Confía la CA en el almacén del sistema (polkit) y en los NSS del usuario (navegadores).
    pub fn ensure_ca_trusted() -> Result<(), String> {
        let ca = crate::net::ca_path();
        if trust_marker_fresh() {
            return Ok(());
        }
        import_nss(&ca);
        let src = sh_quote(&ca.to_string_lossy());
        let cmd = if Path::new("/usr/local/share/ca-certificates").is_dir() {
            format!("install -m644 {src} /usr/local/share/ca-certificates/rusty-hosts.crt && update-ca-certificates") // Debian/Ubuntu
        } else if Path::new("/etc/pki/ca-trust/source/anchors").is_dir() {
            format!("install -m644 {src} /etc/pki/ca-trust/source/anchors/rusty-hosts.crt && update-ca-trust") // Fedora/RHEL
        } else if Path::new("/etc/ca-certificates/trust-source/anchors").is_dir() {
            format!("install -m644 {src} /etc/ca-certificates/trust-source/anchors/rusty-hosts.crt && update-ca-trust") // Arch
        } else {
            return Err("no se reconoce el almacén de certificados del sistema".into());
        };
        admin(&cmd)?;
        mark_trusted()
    }

    /// Los puertos <1024 requieren CAP_NET_BIND_SERVICE: si falla el bind a :443, se concede con `setcap` y se reinicia.
    pub fn ensure_low_ports() {
        use std::os::unix::process::CommandExt;
        let denied = matches!(std::net::TcpListener::bind("0.0.0.0:443"), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied);
        if !denied || std::env::var_os("RUSTY_HOSTS_CAP_TRIED").is_some() {
            return;
        }
        let Ok(exe) = std::env::current_exe() else { return };
        match admin(&format!("setcap cap_net_bind_service=+ep {}", sh_quote(&exe.to_string_lossy()))) {
            Ok(()) => {
                let err = Command::new(&exe).args(std::env::args().skip(1)).env("RUSTY_HOSTS_CAP_TRIED", "1").exec();
                eprintln!("no se pudo reiniciar: {err}");
            }
            Err(e) => notify(&format!("No se pudo permitir el puerto 443 (setcap): {e}")),
        }
    }

    /// Entrada XDG autostart (GNOME, KDE, XFCE…).
    pub fn set_autostart(on: bool, exe: &Path) -> Result<PathBuf, String> {
        let base = std::env::var("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config")
        });
        let file = base.join("autostart/rusty-hosts.desktop");
        if !on {
            let _ = std::fs::remove_file(&file);
            return Ok(file);
        }
        let exe = exe.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Rusty Hosts\nComment=Local hosts with HTTPS for your dev servers\nExec=\"{exe}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
        );
        std::fs::create_dir_all(file.parent().unwrap())
            .and_then(|_| std::fs::write(&file, entry))
            .map_err(|e| format!("{}: {e}", file.display()))?;
        Ok(file)
    }
}

// =================================================================================== Windows
#[cfg(target_os = "windows")]
mod imp {
    use super::*;

    /// Ejecuta un script PowerShell elevado (UAC). Va en -EncodedCommand: no hay que escapar nada.
    pub(crate) fn admin(script: &str) -> Result<(), String> {
        let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let outer = format!(
            "$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-EncodedCommand','{}'; exit $p.ExitCode",
            b64(&utf16)
        );
        let o = cmd("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &outer]).output().map_err(|e| e.to_string())?;
        o.status.success().then_some(()).ok_or_else(|| {
            let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if e.is_empty() { "operación cancelada o fallida".into() } else { e }
        })
    }

    /// TLDs con regla NRPT de Rusty Hosts (Windows enruta `.tld` a nuestro DNS en 127.0.0.1:53).
    pub fn our_resolvers() -> Vec<String> {
        powershell("Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'rusty-hosts' } | ForEach-Object { $_.Namespace }")
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().trim_start_matches('.').to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    /// Quita nuestras reglas NRPT: sin la app, ese DNS no existe y el TLD dejaría de resolver.
    pub fn remove_resolvers(tlds: &[String]) {
        if !tlds.is_empty() {
            let _ = admin("Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'rusty-hosts' } | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache");
        }
    }

    pub fn ensure_resolver(tld: &str) -> Result<(), String> {
        if !crate::config::valid_tld(tld) {
            return Err(format!("TLD inválido: {tld}"));
        }
        if our_resolvers().iter().any(|t| t == tld) {
            return Ok(());
        }
        admin(&format!(
            "Add-DnsClientNrptRule -Namespace '.{tld}' -NameServers '127.0.0.1' -Comment 'rusty-hosts'; Clear-DnsClientCache"
        ))
    }

    /// Confía la CA en el almacén Root del usuario (Windows muestra su propio aviso de confirmación).
    pub fn ensure_ca_trusted() -> Result<(), String> {
        let ca = crate::net::ca_path();
        if trust_marker_fresh() {
            return Ok(());
        }
        // Retira una CA anterior (p. ej. al cambiar de TLD) antes de añadir la vigente.
        let _ = cmd("certutil").args(["-user", "-delstore", "Root", "Rusty Hosts Local CA"]).output();
        let o = cmd("certutil").args(["-user", "-addstore", "Root"]).arg(&ca).output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err("no se confió en la CA (¿cancelaste el aviso de Windows?)".into());
        }
        mark_trusted()
    }

    /// Entrada en HKCU\...\Run.
    pub fn set_autostart(on: bool, exe: &Path) -> Result<PathBuf, String> {
        const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let o = if on {
            cmd("reg").args(["add", KEY, "/v", "RustyHosts", "/t", "REG_SZ", "/d"]).arg(format!("\"{}\"", exe.display())).arg("/f").output()
        } else {
            cmd("reg").args(["delete", KEY, "/v", "RustyHosts", "/f"]).output()
        }
        .map_err(|e| e.to_string())?;
        if on && !o.status.success() {
            return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
        }
        Ok(PathBuf::from(format!(r"{KEY}\RustyHosts")))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64() {
        assert_eq!(super::b64(b""), "");
        assert_eq!(super::b64(b"f"), "Zg==");
        assert_eq!(super::b64(b"fo"), "Zm8=");
        assert_eq!(super::b64(b"foo"), "Zm9v");
        assert_eq!(super::b64(b"foobar"), "Zm9vYmFy");
    }
}
