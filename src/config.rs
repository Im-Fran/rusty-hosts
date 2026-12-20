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

pub fn dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Application Support/rusty-hosts")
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

/// Normaliza lo que escribe el usuario en "URL personalizada" a un hostname válido.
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
    Some(if s.contains('.') { s } else { format!("{s}.{tld}") })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts() {
        assert_eq!(clean_host("https://Foo.test/x", "dev").as_deref(), Some("foo.test"));
        assert_eq!(clean_host("foo", "dev").as_deref(), Some("foo.dev"));
        assert_eq!(clean_host("a b", "dev"), None);
        assert!(valid_tld("dev") && !valid_tld("d") && !valid_tld("a.b"));
    }
}
