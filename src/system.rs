use std::process::Command;

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Ejecuta un comando shell con privilegios de admin (diálogo nativo de macOS).
fn admin(cmd: &str) -> Result<(), String> {
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let o = Command::new("osascript").args(["-e", &script]).output().map_err(|e| e.to_string())?;
    o.status.success().then_some(()).ok_or_else(|| String::from_utf8_lossy(&o.stderr).trim().to_string())
}

/// Crea /etc/resolver/<tld> para que macOS pregunte a nuestro DNS por ese TLD (pide contraseña una sola vez por TLD).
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

/// Borra los /etc/resolver/<tld> que creamos: sin la app, ese DNS no existe y el TLD dejaría de resolver.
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

/// Confía la CA local en el llavero del usuario (macOS pide autorización una vez).
pub fn ensure_ca_trusted() -> Result<(), String> {
    let ca = crate::net::ca_path().map_err(|e| e.to_string())?;
    let ca = ca.to_string_lossy().to_string();
    let trusted = Command::new("security").args(["verify-cert", "-c", &ca, "-p", "ssl"]).output().is_ok_and(|o| o.status.success());
    if trusted {
        return Ok(());
    }
    let kc = format!("{}/Library/Keychains/login.keychain-db", std::env::var("HOME").unwrap_or_default());
    let o = Command::new("security").args(["add-trusted-cert", "-r", "trustRoot", "-k", &kc, &ca]).output().map_err(|e| e.to_string())?;
    o.status.success().then_some(()).ok_or_else(|| String::from_utf8_lossy(&o.stderr).trim().to_string())
}

pub fn open_url(url: &str) {
    let _ = Command::new("open").arg(url).spawn();
}

pub fn notify(msg: &str) {
    let m = msg.replace('\\', "\\\\").replace('"', "\\\"");
    let _ = Command::new("osascript").args(["-e", &format!("display notification \"{m}\" with title \"Rusty Hosts\"")]).spawn();
}
