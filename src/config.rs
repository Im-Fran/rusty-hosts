use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub tld: String,
    /// Proyectos a los que no se vuelve a preguntar.
    pub ignored: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self { tld: "dev".into(), ignored: vec![] }
    }
}

pub fn home() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    PathBuf::from(std::env::var(var).unwrap_or_default())
}

pub fn dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RUSTY_HOSTS_DIR") {
        return PathBuf::from(d); // pruebas
    }
    #[cfg(target_os = "macos")]
    return home().join("Library/Application Support/rusty-hosts");
    #[cfg(target_os = "windows")]
    return std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| home()).join("rusty-hosts");
    #[cfg(target_os = "linux")]
    return std::env::var("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|_| home().join(".config")).join("rusty-hosts");
}

/// Dónde `--install` deja el binario.
pub fn bin_dir() -> PathBuf {
    #[cfg(windows)]
    return std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|_| home()).join("Programs/rusty-hosts");
    #[cfg(not(windows))]
    return home().join(".local/bin");
}

pub fn bin_name() -> &'static str {
    if cfg!(windows) { "rusty-hosts.exe" } else { "rusty-hosts" }
}

pub fn pidfile() -> PathBuf {
    dir().join("rusty-hosts.pid")
}

impl Config {
    pub fn load() -> Self {
        std::fs::read(dir().join("config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let _ = std::fs::create_dir_all(dir());
        let _ = std::fs::write(dir().join("config.json"), serde_json::to_vec_pretty(self).unwrap());
    }
}

/// Un TLD válido: solo letras/dígitos, 2 a 24 caracteres.
pub fn valid_tld(t: &str) -> bool {
    (2..=24).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// TLDs reservados (RFC 2606/6761) permitidos además del configurado: evitan secuestrar TLDs públicos.
const RESERVED_TLDS: &[&str] = &["test", "localhost"];

/// Normaliza lo que escribe el usuario en "URL personalizada" a un hostname válido,
/// bajo el TLD configurado o uno reservado.
pub fn clean_host(input: &str, tld: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    let s = s.split("://").last()?.split(['/', ':', '?', '#']).next()?.to_string();
    let ok = !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !ok {
        return None;
    }
    let host = if s.contains('.') { s } else { format!("{s}.{tld}") };
    let last = host.rsplit('.').next()?;
    (last == tld || RESERVED_TLDS.contains(&last)).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts() {
        assert_eq!(clean_host("https://Foo.test/x", "dev").as_deref(), Some("foo.test"));
        assert_eq!(clean_host("foo", "dev").as_deref(), Some("foo.dev"));
        assert_eq!(clean_host("a b", "dev"), None);
        assert_eq!(clean_host("foo.dev", "dev").as_deref(), Some("foo.dev"));
        assert_eq!(clean_host("google.com", "dev"), None);
        assert_eq!(clean_host("x.localhost", "dev").as_deref(), Some("x.localhost"));
        assert!(valid_tld("dev") && !valid_tld("d") && !valid_tld("a.b"));
    }
}
