use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::io::{Read, Write};
use std::process::Command;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Detected {
    pub port: u16,
    pub pid: u32,
    pub addr: SocketAddr,
    pub name: String,
}

struct Listener {
    pid: u32,
    port: u16,
    addr: SocketAddr,
}

// Puertos de bases de datos y similares: no vale la pena sondearlos como HTTP.
const SKIP: &[u16] = &[22, 3306, 5432, 6379, 11211, 27017, 9092, 5672];

fn parse_lsof(out: &str) -> Vec<Listener> {
    let (mut pid, mut v, mut seen) = (0u32, vec![], std::collections::HashSet::new());
    for line in out.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().unwrap_or(0);
        } else if let Some(n) = line.strip_prefix('n') {
            let Some((host, port)) = n.rsplit_once(':') else { continue };
            let Ok(port) = port.parse::<u16>() else { continue };
            let ip: IpAddr = match host {
                "[::1]" => Ipv6Addr::LOCALHOST.into(),
                "*" | "[::]" | "0.0.0.0" => Ipv4Addr::LOCALHOST.into(),
                h => h.parse().unwrap_or(Ipv4Addr::LOCALHOST.into()),
            };
            if pid != 0 && seen.insert((pid, port)) {
                v.push(Listener { pid, port, addr: SocketAddr::new(ip, port) });
            }
        }
    }
    v
}

fn listeners() -> Vec<Listener> {
    Command::new("lsof")
        .args(["-iTCP", "-sTCP:LISTEN", "-nP", "-Fpn"])
        .output()
        .map(|o| parse_lsof(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn cwd(pid: u32) -> Option<String> {
    let o = Command::new("lsof").args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"]).output().ok()?;
    String::from_utf8_lossy(&o.stdout).lines().find_map(|l| l.strip_prefix('n').map(String::from))
}

fn is_http(addr: SocketAddr) -> bool {
    let t = Duration::from_millis(400);
    let Ok(mut s) = TcpStream::connect_timeout(&addr, t) else { return false };
    let _ = s.set_read_timeout(Some(t));
    let _ = s.set_write_timeout(Some(t));
    let mut b = [0u8; 5];
    s.write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n").is_ok() && s.read_exact(&mut b).is_ok() && &b == b"HTTP/"
}

/// Nombre de proyecto a partir de la carpeta: minúsculas, solo [a-z0-9.-].
fn project_name(dir: &str) -> Option<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    if dir == "/" || dir == home || ["/System", "/usr", "/Applications", "/Library"].iter().any(|p| dir.starts_with(p)) {
        return None;
    }
    let n: String = std::path::Path::new(dir)
        .file_name()?
        .to_string_lossy()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
        .collect();
    let n = n.trim_matches(['.', '-']).to_string();
    (!n.is_empty()).then_some(n)
}

fn inspect(l: &Listener) -> Option<Detected> {
    if l.pid == std::process::id() || SKIP.contains(&l.port) {
        return None;
    }
    let name = project_name(&cwd(l.pid)?)?;
    is_http(l.addr).then(|| Detected { port: l.port, pid: l.pid, addr: l.addr, name })
}

/// Sondea cada 2 s; avisa de puertos nuevos y de los que desaparecen.
pub fn watch(on_new: impl Fn(Detected) + Send + 'static, on_gone: impl Fn(u16) + Send + 'static) {
    std::thread::spawn(move || {
        let mut known: HashMap<u16, u32> = HashMap::new();
        loop {
            let now = listeners();
            for l in &now {
                if known.get(&l.port) != Some(&l.pid) {
                    known.insert(l.port, l.pid);
                    if let Some(d) = inspect(l) {
                        on_new(d);
                    }
                }
            }
            let gone: Vec<u16> = known.keys().filter(|p| !now.iter().any(|l| l.port == **p)).copied().collect();
            for p in gone {
                known.remove(&p);
                on_gone(p);
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        let l = parse_lsof("p10\nn*:8000\nn[::1]:8000\np11\nn127.0.0.1:3000\n");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].pid, l[0].port), (10, 8000));
        assert_eq!(l[1].addr.to_string(), "127.0.0.1:3000");
        assert_eq!(project_name("/Users/x/dev/Mi.UTEM").as_deref(), Some("mi.utem"));
        assert_eq!(project_name("/"), None);
    }
}
