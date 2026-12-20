use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::io::{Read, Write};
use crate::system::cmd;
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

fn to_addr(host: &str, port: u16) -> SocketAddr {
    let host = host.split('%').next().unwrap_or(host); // "0.0.0.0%lo"
    let ip: IpAddr = match host {
        "[::1]" => Ipv6Addr::LOCALHOST.into(),
        "*" | "[::]" | "0.0.0.0" => Ipv4Addr::LOCALHOST.into(),
        h => h.parse().unwrap_or(Ipv4Addr::LOCALHOST.into()),
    };
    SocketAddr::new(ip, port)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_lsof(out: &str) -> Vec<Listener> {
    let (mut pid, mut v, mut seen) = (0u32, vec![], std::collections::HashSet::new());
    for line in out.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().unwrap_or(0);
        } else if let Some(n) = line.strip_prefix('n') {
            let Some((host, port)) = n.rsplit_once(':') else { continue };
            let Ok(port) = port.parse::<u16>() else { continue };
            if pid != 0 && seen.insert((pid, port)) {
                v.push(Listener { pid, port, addr: to_addr(host, port) });
            }
        }
    }
    v
}

/// `ss -H -ltnp`: "LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=12,fd=19))".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_ss(out: &str) -> Vec<Listener> {
    let mut v = vec![];
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(users)) = (f.get(3), f.last()) else { continue };
        let Some((host, port)) = local.rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let Some(pid) = users.split("pid=").nth(1).and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next()).and_then(|s| s.parse().ok()) else { continue };
        if !v.iter().any(|l: &Listener| l.pid == pid && l.port == port) {
            v.push(Listener { pid, port, addr: to_addr(host, port) });
        }
    }
    v
}

/// `netstat -ano`: "  TCP  0.0.0.0:3000  0.0.0.0:0  LISTENING  1234". El estado va localizado
/// ("ESCUCHANDO"), así que se detecta por el remoto con puerto 0.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_netstat(out: &str) -> Vec<Listener> {
    let mut v: Vec<Listener> = vec![];
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 || f[0] != "TCP" || !f[2].ends_with(":0") {
            continue;
        }
        let Some((host, port)) = f[1].rsplit_once(':') else { continue };
        let (Ok(port), Ok(pid)) = (port.parse::<u16>(), f[f.len() - 1].parse::<u32>()) else { continue };
        if pid > 4 && !v.iter().any(|l| l.pid == pid && l.port == port) {
            v.push(Listener { pid, port, addr: to_addr(host, port) });
        }
    }
    v
}

#[cfg(windows)]
fn listeners() -> Vec<Listener> {
    cmd("netstat").arg("-ano").output().map(|o| parse_netstat(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn listeners() -> Vec<Listener> {
    cmd("lsof")
        .args(["-iTCP", "-sTCP:LISTEN", "-nP", "-Fpn"])
        .output()
        .map(|o| parse_lsof(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn listeners() -> Vec<Listener> {
    cmd("ss")
        .args(["-H", "-ltnp"])
        .output()
        .map(|o| parse_ss(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn cwd(pid: u32) -> Option<String> {
    let o = cmd("lsof").args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"]).output().ok()?;
    String::from_utf8_lossy(&o.stdout).lines().find_map(|l| l.strip_prefix('n').map(String::from))
}

/// Directorio de trabajo de otro proceso (lee su PEB; falla con procesos elevados o de otro usuario).
#[cfg(windows)]
fn cwd(pid: u32) -> Option<String> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let pid = Pid::from_u32(pid);
    let mut s = System::new().ok()?;
    s.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing().with_cwd(UpdateKind::Always));
    s.process(pid)?.cwd().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn cwd(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok().map(|p| p.to_string_lossy().into_owned())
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
    let low = dir.to_lowercase().replace('\\', "/");
    let home = crate::config::home().to_string_lossy().to_lowercase().replace('\\', "/");
    const SYSTEM: &[&str] = &[
        "/system", "/usr", "/applications", "/library", "/proc", "/sys", "/run", "/var/lib", "/snap", "/lib",
        "c:/windows", "c:/program files", "c:/programdata",
    ];
    if low == "/" || low.trim_end_matches('/') == home || SYSTEM.iter().any(|p| low.starts_with(p)) {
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
        let l = parse_ss("LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=1234,fd=19),(\"node\",pid=1235,fd=19))\nLISTEN 0 128 *:8000 *:* users:((\"python3\",pid=77,fd=3))\nLISTEN 0 4096 [::1]:5173 [::]:*\nLISTEN 0 4096 0.0.0.0%lo:53 0.0.0.0:* users:((\"resolved\",pid=5,fd=9))\n");
        assert_eq!(l.len(), 3);
        assert_eq!((l[0].pid, l[0].port, l[0].addr.to_string()), (1234, 3000, "127.0.0.1:3000".into()));
        assert_eq!((l[1].pid, l[1].addr.to_string()), (77, "127.0.0.1:8000".into()));
        assert_eq!(l[2].port, 53);
        let n = parse_netstat("Active Connections\r\n  Proto  Local Address  Foreign Address  State  PID\r\n  TCP    0.0.0.0:3000   0.0.0.0:0   ESCUCHANDO   1234\r\n  TCP    [::1]:5173   [::]:0   LISTENING   99\r\n  TCP    10.0.0.2:50000   1.1.1.1:443   ESTABLISHED   99\r\n  TCP    0.0.0.0:445   0.0.0.0:0   LISTENING   4\r\n  UDP    0.0.0.0:53   *:*   77\r\n");
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].pid, n[0].port), (1234, 3000));
        assert_eq!(n[1].addr.to_string(), "[::1]:5173");
        #[cfg(windows)]
        assert_eq!(project_name("C:\\Users\\x\\dev\\Mi.UTEM").as_deref(), Some("mi.utem"));
        assert_eq!(project_name("C:\\Windows\\System32"), None);
    }
}
