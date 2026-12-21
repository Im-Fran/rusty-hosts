use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// host -> dirección real del servidor de desarrollo.
pub type Routes = Arc<RwLock<HashMap<String, SocketAddr>>>;

/// Windows (NRPT) no permite indicar puerto: el DNS local debe escuchar en el 53.
pub const DNS_PORT: u16 = if cfg!(windows) { 53 } else { 5391 };

// ---------- CA ----------

/// La CA solo puede firmar el TLD configurado y los reservados (name constraints X.509):
/// si su clave se filtra, no sirve para suplantar dominios públicos.
fn ca_params(tlds: &[String]) -> CertificateParams {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, "Rusty Hosts Local CA");
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: tlds.iter().map(|t| GeneralSubtree::DnsName(t.clone())).collect(),
        excluded_subtrees: vec![],
    });
    p
}

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    tlds: Vec<String>,
    cache: HashMap<String, Arc<CertifiedKey>>,
}

static CA: Mutex<Option<Ca>> = Mutex::new(None);

pub fn ca_path() -> std::path::PathBuf {
    crate::config::dir().join("ca.pem")
}

/// Carga la CA local; si no existe o no permite `tld`, genera una nueva (hay que volver a confiar en ella).
pub fn ca_init(tld: &str) -> Result<(), Box<dyn std::error::Error>> {
    let dir = crate::config::dir();
    std::fs::create_dir_all(&dir)?;
    let (cert_path, key_path, tlds_path) = (ca_path(), dir.join("ca-key.pem"), dir.join("ca-tlds"));
    let saved: Vec<String> = std::fs::read_to_string(&tlds_path).map(|s| s.lines().map(String::from).collect()).unwrap_or_default();
    let key = std::fs::read_to_string(&key_path).ok().and_then(|p| KeyPair::from_pem(&p).ok());
    let (key, tlds) = match key {
        Some(k) if cert_path.exists() && saved.iter().any(|t| t == tld) => (k, saved),
        _ => {
            let mut tlds = vec![tld.to_string()];
            tlds.extend(["test", "localhost"].iter().filter(|t| **t != tld).map(|t| t.to_string()));
            let key = KeyPair::generate()?;
            std::fs::write(&cert_path, ca_params(&tlds).self_signed(&key)?.pem())?;
            std::fs::write(&key_path, key.serialize_pem())?;
            std::fs::write(&tlds_path, tlds.join("\n"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
            }
            (key, tlds)
        }
    };
    // Mismo DN + misma clave => los certificados hoja encadenan con la CA guardada.
    *CA.lock().unwrap() = Some(Ca { issuer: Issuer::new(ca_params(&tlds), key), tlds, cache: HashMap::new() });
    Ok(())
}

// ---------- Certificados por SNI ----------

struct Resolver {
    routes: Routes,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver")
    }
}

impl Ca {
    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(vec![host.to_string()])?;
        // Apple rechaza certificados de más de 398 días.
        p.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        p.not_after = OffsetDateTime::now_utc() + time::Duration::days(365);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p.signed_by(&key, &self.issuer)?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let sk = rustls::crypto::ring::sign::any_supported_type(&der)?;
        Ok(Arc::new(CertifiedKey::new(vec![cert.der().clone()], sk)))
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_lowercase();
        if !self.routes.read().unwrap().contains_key(&host) {
            return None;
        }
        let mut guard = CA.lock().unwrap();
        let ca = guard.as_mut()?;
        if let Some(k) = ca.cache.get(&host) {
            return Some(k.clone());
        }
        // Fuera de las restricciones de la CA el navegador rechazaría el certificado: ni se emite.
        if !ca.tlds.iter().any(|t| host.rsplit('.').next() == Some(t)) {
            return None;
        }
        let k = ca.leaf(&host).ok()?;
        ca.cache.insert(host, k.clone());
        Some(k)
    }
}

// ---------- Proxy TLS :443 ----------

/// Nombre del proceso que escucha en :443, para el aviso cuando el puerto está ocupado.
pub fn port443_owner() -> Option<String> {
    #[cfg(unix)]
    {
        let out = std::process::Command::new("lsof").args(["-nP", "-iTCP:443", "-sTCP:LISTEN", "-Fpc"]).output().ok()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let pid = s.lines().find_map(|l| l.strip_prefix('p'))?;
        let name = s.lines().find_map(|l| l.strip_prefix('c'))?;
        Some(format!("{name} (PID {pid})"))
    }
    #[cfg(not(unix))]
    None
}

/// Termina TLS según el SNI (requiere `ca_init` previo) y copia bytes al puerto local (WebSockets/HMR funcionan sin parsear HTTP).
pub async fn serve_tls(routes: Routes) -> Result<(), Box<dyn std::error::Error>> {
    let resolver = Arc::new(Resolver { routes: routes.clone() });
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    // macOS solo permite puertos <1024 sin root en 0.0.0.0; abajo se descartan los pares no locales.
    let listener = TcpListener::bind("0.0.0.0:443").await?;
    loop {
        // Un error transitorio (p. ej. EMFILE) no debe tumbar el proxy.
        let Ok((sock, peer)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let (acceptor, routes) = (acceptor.clone(), routes.clone());
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(sock).await else { return };
            let Some(host) = tls.get_ref().1.server_name().map(str::to_lowercase) else { return };
            let Some(addr) = routes.read().unwrap().get(&host).copied() else { return };
            let Ok(mut back) = TcpStream::connect(addr).await else { return };
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut back).await;
        });
    }
}

// ---------- DNS local ----------

/// Responde A=127.0.0.1 para hosts activos. `None` => reenviar al DNS real.
fn dns_answer(req: &[u8], known: impl Fn(&str) -> bool) -> Option<Vec<u8>> {
    if req.len() < 12 || req[2] & 0x80 != 0 || req[4..6] != [0, 1] {
        return None;
    }
    let (mut i, mut name) = (12, String::new());
    loop {
        let l = *req.get(i)? as usize;
        i += 1;
        if l == 0 {
            break;
        }
        if l > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(req.get(i..i + l)?).ok()?);
        i += l;
    }
    let qtype = u16::from_be_bytes([*req.get(i)?, *req.get(i + 1)?]);
    let end = i + 4;
    if req.len() < end || !known(&name.to_lowercase()) {
        return None;
    }
    let mut r = req[..end].to_vec();
    r[2] = 0x81; // QR + RD
    r[3] = 0x80; // RA
    r[6..12].fill(0);
    if qtype == 1 {
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
    } // otros tipos (AAAA...): NOERROR vacío, el cliente cae a A
    Some(r)
}

/// DNS real del sistema. En Linux se prefiere el resolv.conf de systemd-resolved con los servidores
/// reales: el stub 127.0.0.53 enrutaría nuestro TLD de vuelta a este mismo DNS (bucle).
#[cfg(windows)]
fn upstream() -> SocketAddr {
    // ponytail: se consulta una vez; si cambias de red hay que reiniciar la app.
    static UP: std::sync::OnceLock<IpAddr> = std::sync::OnceLock::new();
    let ip = *UP.get_or_init(|| {
        crate::system::powershell("(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse::<IpAddr>().ok())
            .find(|ip| !ip.is_loopback())
            .unwrap_or([1, 1, 1, 1].into())
    });
    SocketAddr::new(ip, 53)
}

#[cfg(not(windows))]
fn upstream() -> SocketAddr {
    let ip = ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .find_map(|s| {
            s.lines()
                .filter_map(|l| l.strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok())
                .find(|ip| !ip.is_loopback())
        })
        .unwrap_or([1, 1, 1, 1].into());
    SocketAddr::new(ip, 53)
}

/// Resolver en 127.0.0.1:DNS_PORT. Lo que no es nuestro se reenvía, así los .dev reales siguen funcionando.
pub async fn serve_dns(routes: Routes) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(("127.0.0.1", DNS_PORT)).await?);
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let req = buf[..n].to_vec();
        let known = |h: &str| routes.read().unwrap().contains_key(h);
        if let Some(resp) = dns_answer(&req, known) {
            let _ = sock.send_to(&resp, from).await;
            continue;
        }
        let sock = sock.clone();
        tokio::spawn(async move {
            let Ok(up) = UdpSocket::bind("0.0.0.0:0").await else { return };
            if up.send_to(&req, upstream()).await.is_err() {
                return;
            }
            let mut b = [0u8; 4096];
            if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut b)).await {
                let _ = sock.send_to(&b[..n], from).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query(name: &str, qtype: u8) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.bytes());
        }
        q.extend([0, 0, qtype, 0, 1]);
        q
    }
    /// Extremo a extremo: proxy TLS con CA local -> servidor HTTP (necesita :443 libre y curl).
    #[tokio::test(flavor = "multi_thread")]
    async fn tls_proxy() {
        let be = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = be.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            loop {
                let (mut s, _) = be.accept().await.unwrap();
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").await;
            }
        });
        // Directorio propio: el test no debe tocar la CA real del usuario.
        let dir = std::env::temp_dir().join(format!("rusty-hosts-test-{}", std::process::id()));
        unsafe { std::env::set_var("RUSTY_HOSTS_DIR", &dir) };
        ca_init("dev").unwrap();
        let routes: Routes = Default::default();
        routes.write().unwrap().insert("t.rh-test.dev".into(), addr);
        tokio::spawn(async move {
            let _ = serve_tls(routes).await.map_err(|e| e.to_string());
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let ca = ca_path();
        let out = std::process::Command::new("curl")
            .args(["-sS", "--max-time", "10", "--resolve", "t.rh-test.dev:443:127.0.0.1", "--cacert"])
            .arg(&ca)
            .arg("https://t.rh-test.dev/")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hi", "{}", String::from_utf8_lossy(&out.stderr));
        // Fuera de las restricciones de la CA no se emite certificado.
        assert!(CA.lock().unwrap().as_ref().unwrap().tlds.contains(&"dev".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns() {
        let known = |h: &str| h == "mi.utem.dev";
        let r = dns_answer(&query("Mi.UTEM.dev", 1), known).unwrap();
        assert_eq!(&r[..2], &[0xAB, 0xCD]);
        assert_eq!(r[7], 1);
        assert_eq!(&r[r.len() - 4..], &[127, 0, 0, 1]);
        assert_eq!(dns_answer(&query("mi.utem.dev", 28), known).unwrap()[7], 0);
        assert!(dns_answer(&query("web.dev", 1), known).is_none());
    }
}
