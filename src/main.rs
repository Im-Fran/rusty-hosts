mod config;
mod detect;
mod net;
mod system;
mod ui;

use config::Config;
use detect::Detected;
use net::Routes;
#[cfg(target_os = "macos")]
use objc2::{class, msg_send, runtime::AnyObject};
use std::collections::{HashMap, HashSet, VecDeque};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS, WindowBuilderExtMacOS, WindowExtMacOS};
#[cfg(target_os = "linux")]
use tao::platform::unix::{WindowBuilderExtUnix, WindowExtUnix};
#[cfg(windows)]
use tao::platform::windows::WindowBuilderExtWindows;
use tao::window::{Window, WindowBuilder, WindowId};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
#[cfg(target_os = "macos")]
use tray_icon::menu::Submenu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};
use wry::WebViewBuilder;
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;

enum Ev {
    New(Detected),
    Gone(u16),
    Menu(MenuEvent),
    Popup(String),
    Settings(String),
    Mapped { d: Detected, host: String, open: bool },
}

struct Win {
    window: Window,
    view: wry::WebView,
}

fn make_win(
    target: &EventLoopWindowTarget<Ev>,
    proxy: &EventLoopProxy<Ev>,
    html: String,
    floating: bool,
    mk: fn(String) -> Ev,
) -> Win {
    let (w, h) = if floating { (360.0, 236.0) } else { (440.0, 400.0) };
    let mut b = WindowBuilder::new().with_inner_size(LogicalSize::new(w, h)).with_resizable(false);
    if floating {
        let m = target.primary_monitor();
        let (pos, size) = m
            .map(|m| {
                let s = m.scale_factor();
                (m.position().to_logical::<f64>(s), m.size().to_logical::<f64>(s))
            })
            .unwrap_or((LogicalPosition::new(0.0, 0.0), LogicalSize::new(1440.0, 900.0)));
        b = b
            .with_decorations(false)
            .with_transparent(true)
            .with_always_on_top(true)
            .with_focused(false)
            .with_visible_on_all_workspaces(true)
            .with_position(LogicalPosition::new(pos.x + size.width - w - 8.0, pos.y + 30.0));
        #[cfg(target_os = "macos")]
        {
            b = b.with_has_shadow(false);
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            b = b.with_skip_taskbar(true);
        }
        #[cfg(windows)]
        {
            b = b.with_undecorated_shadow(false);
        }
    } else {
        b = b.with_title("Rusty Hosts — Configuración");
    }
    let window = b.build(target).unwrap();
    let p = proxy.clone();
    let wb = WebViewBuilder::new()
        .with_html(html)
        .with_transparent(floating)
        .with_accept_first_mouse(true)
        .with_ipc_handler(move |r| {
            let _ = p.send_event(mk(r.body().clone()));
        });
    #[cfg(not(target_os = "linux"))]
    let view = wb.build(&window).unwrap();
    #[cfg(target_os = "linux")]
    let view = wb.build_gtk(window.default_vbox().expect("ventana GTK")).unwrap();
    #[cfg(target_os = "macos")]
    unsafe {
        let ns = window.ns_window() as *mut AnyObject;
        if floating {
            // Por encima de todo (incluidas apps a pantalla completa) y en todos los Spaces.
            let _: () = msg_send![ns, setLevel: 1000isize];
            let _: () = msg_send![ns, setCollectionBehavior: (1usize << 0) | (1 << 4) | (1 << 8)];
            let _: () = msg_send![ns, setHidesOnDeactivate: false];
            let _: () = msg_send![ns, orderFrontRegardless];
        } else {
            let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
            let _: () = msg_send![app, activateIgnoringOtherApps: true];
        }
    }
    #[cfg(not(target_os = "macos"))]
    if !floating {
        window.set_focus();
    }
    Win { window, view }
}

fn tray_icon() -> Icon {
    // Globo de 36px dibujado a mano; plantilla (negro + alfa) para que macOS lo tiña.
    const N: usize = 36;
    let (c, r) = (17.5f32, 14.0f32);
    let shade = if cfg!(target_os = "macos") { 0 } else { 255 }; // macOS lo tiñe como plantilla
    let mut px = vec![0u8; N * N * 4];
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let d = (dx * dx + dy * dy).sqrt();
            let ring = (d - r).abs() < 1.2;
            let equator = dy.abs() < 0.9 && d < r;
            let (a, b) = (r * 0.45, r);
            let meridian = ((dx / a).powi(2) + (dy / b).powi(2) - 1.0).abs() < 0.12;
            if ring || equator || meridian {
                let i = (y * N + x) * 4;
                px[i..i + 3].fill(shade);
                px[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(px, N as u32, N as u32).unwrap()
}

struct App {
    cfg: Config,
    routes: Routes,
    proxy: EventLoopProxy<Ev>,
    /// puerto -> (host, proceso que lo originó)
    active: HashMap<u16, (String, Detected)>,
    /// TLDs para los que esta sesión instaló /etc/resolver
    resolvers: HashSet<String>,
    live: HashSet<u16>,
    pending: VecDeque<Detected>,
    popup: Option<(Win, Detected)>,
    settings: Option<Win>,
    tray: Option<TrayIcon>,
}

impl App {
    fn rebuild_menu(&self) {
        let Some(tray) = &self.tray else { return };
        let menu = Menu::new();
        let mut hosts: Vec<_> = self.active.iter().collect();
        hosts.sort_by_key(|(p, _)| **p);
        if hosts.is_empty() {
            let _ = menu.append(&MenuItem::new("Sin servidores activos", false, None));
        }
        for (port, (host, _)) in hosts {
            let _ = menu.append(&MenuItem::with_id(format!("open:{host}"), format!("{host}  →  :{port}"), true, None));
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id("settings", "Configuración…", true, None));
        let _ = menu.append(&MenuItem::with_id("quit", "Salir de Rusty Hosts", true, None));
        tray.set_menu(Some(Box::new(menu)));
    }

    fn show_next(&mut self, target: &EventLoopWindowTarget<Ev>) {
        if self.popup.is_some() {
            return;
        }
        if let Some(d) = self.pending.pop_front() {
            let host = format!("{}.{}", d.name, self.cfg.tld);
            let html = ui::popup(&d.name, d.port, &host);
            self.popup = Some((make_win(target, &self.proxy, html, true, Ev::Popup), d));
        }
    }

    /// Prepara DNS/CA en segundo plano (puede pedir contraseña) y registra la ruta.
    fn activate(&self, d: Detected, host: String, open: bool) {
        let (routes, proxy) = (self.routes.clone(), self.proxy.clone());
        std::thread::spawn(move || {
            let tld = host.rsplit('.').next().unwrap_or_default().to_string();
            match system::ensure_resolver(&tld).and_then(|_| system::ensure_ca_trusted()) {
                Ok(()) => {
                    routes.write().unwrap().insert(host.clone(), d.addr);
                    let _ = proxy.send_event(Ev::Mapped { d, host, open });
                }
                Err(e) => system::notify(&format!("No se pudo configurar {host}: {e}")),
            }
        });
    }

    fn render_settings(&self) {
        if let Some(s) = &self.settings {
            let st = serde_json::json!({ "tld": self.cfg.tld, "ignored": self.cfg.ignored }).to_string().replace('<', "\\u003c");
            let _ = s.view.evaluate_script(&format!("render({st})"));
        }
    }

    /// Devuelve true si hay que salir.
    fn handle(&mut self, ev: Ev, target: &EventLoopWindowTarget<Ev>) -> bool {
        match ev {
            Ev::New(d) => {
                self.live.insert(d.port);
                if let Some((host, old)) = self.active.get(&d.port).cloned() {
                    if old.pid == d.pid {
                        return false;
                    }
                    if old.name == d.name {
                        // Mismo proyecto reiniciado (otro pid): se conserva el host.
                        self.routes.write().unwrap().insert(host.clone(), d.addr);
                        self.active.insert(d.port, (host, d));
                        return false;
                    }
                    // Otro proceso tomó el puerto: la ruta anterior ya no es suya.
                    self.routes.write().unwrap().remove(&host);
                    self.active.remove(&d.port);
                    self.rebuild_menu();
                }
                let dup = self.active.contains_key(&d.port)
                    || self.pending.iter().any(|p| p.port == d.port)
                    || self.popup.as_ref().is_some_and(|(_, p)| p.port == d.port);
                if !dup && !self.cfg.ignored.contains(&d.name) {
                    self.pending.push_back(d);
                    self.show_next(target);
                }
            }
            Ev::Gone(port) => {
                self.live.remove(&port);
                if let Some((h, _)) = self.active.remove(&port) {
                    self.routes.write().unwrap().remove(&h);
                }
                self.pending.retain(|p| p.port != port);
                if self.popup.as_ref().is_some_and(|(_, p)| p.port == port) {
                    self.popup = None;
                    self.show_next(target);
                }
                self.rebuild_menu();
            }
            Ev::Mapped { d, host, open } => {
                if self.live.contains(&d.port) {
                    if open {
                        system::open_url(&format!("https://{host}"));
                    }
                    if let Some(tld) = host.rsplit('.').next() {
                        self.resolvers.insert(tld.to_string());
                    }
                    self.active.insert(d.port, (host, d));
                    self.rebuild_menu();
                } else {
                    self.routes.write().unwrap().remove(&host); // el puerto murió mientras se configuraba
                }
            }
            Ev::Popup(msg) => {
                let Some((_, d)) = self.popup.as_ref().map(|(w, d)| (w, d.clone())) else { return false };
                match msg.split_once(':').unwrap_or((&msg, "")) {
                    ("open", _) => {
                        self.popup = None;
                        let host = format!("{}.{}", d.name, self.cfg.tld);
                        self.activate(d, host, true);
                    }
                    ("custom", v) => match config::clean_host(v, &self.cfg.tld) {
                        Some(host) => {
                            self.popup = None;
                            self.activate(d, host, true);
                        }
                        None => {
                            let _ = self.popup.as_ref().unwrap().0.view.evaluate_script("bad()");
                            return false;
                        }
                    },
                    ("ignore", _) => {
                        self.popup = None;
                        self.cfg.ignored.push(d.name.clone());
                        self.cfg.save();
                        self.pending.retain(|p| p.name != d.name);
                        self.render_settings();
                    }
                    _ => self.popup = None,
                }
                self.show_next(target);
            }
            Ev::Settings(msg) => match msg.split_once(':').unwrap_or((&msg, "")) {
                ("tld", v) if config::valid_tld(v) => {
                    // La CA solo firma su lista de TLDs: se regenera (y se vuelve a confiar) si no incluye el nuevo.
                    if let Err(e) = net::ca_init(v) {
                        system::notify(&format!("No se pudo preparar la CA para .{v}: {e}"));
                        return false;
                    }
                    self.cfg.tld = v.to_string();
                    self.cfg.save();
                    self.render_settings();
                }
                ("tld", _) => {
                    let _ = self.settings.as_ref().map(|s| s.view.evaluate_script("bad()"));
                }
                ("unignore", n) => {
                    self.cfg.ignored.retain(|x| x != n);
                    self.cfg.save();
                    self.render_settings();
                }
                _ => {}
            },
            Ev::Menu(e) => match e.id.0.as_str() {
                "quit" => {
                    let tlds: Vec<String> = self.resolvers.iter().cloned().collect();
                    system::remove_resolvers(&tlds);
                    let _ = std::fs::remove_file(config::pidfile());
                    return true;
                }
                "settings" => {
                    if let Some(s) = &self.settings {
                        s.window.set_focus();
                    } else {
                        let html = ui::settings(&self.cfg.tld, &self.cfg.ignored);
                        self.settings = Some(make_win(target, &self.proxy, html, false, Ev::Settings));
                    }
                }
                id => {
                    if let Some(h) = id.strip_prefix("open:") {
                        system::open_url(&format!("https://{h}"));
                    }
                }
            },
        }
        false
    }

    fn window_closed(&mut self, id: WindowId) {
        if self.settings.as_ref().is_some_and(|s| s.window.id() == id) {
            self.settings = None;
        }
    }
}

/// `--background`: relanza el binario desvinculado de la terminal y termina.
fn background() -> ! {
    use std::process::{Command, Stdio};
    // Si el puerto del DNS local ya está tomado, ya hay una instancia corriendo.
    if std::net::UdpSocket::bind(("127.0.0.1", net::DNS_PORT)).is_err() {
        eprintln!("Rusty Hosts ya está corriendo (o el puerto DNS {} está en uso).", net::DNS_PORT);
        std::process::exit(1);
    }
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0); // grupo propio: Ctrl-C o cerrar la terminal no lo mata
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0208); // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
    }
    let child = cmd.spawn().expect("no se pudo lanzar en segundo plano");
    println!("Rusty Hosts corriendo en segundo plano (pid {}). Para detenerlo: rusty-hosts stop", child.id());
    std::process::exit(0)
}

/// `--install`: copia el binario a ~/.local/bin (macOS/Linux) o %LOCALAPPDATA%\Programs\rusty-hosts (Windows).
fn install() -> ! {
    let dir = config::bin_dir();
    let dest = dir.join(config::bin_name());
    let res = std::fs::create_dir_all(&dir).and_then(|_| {
        let _ = std::fs::remove_file(&dest); // archivo nuevo: macOS invalida la firma si se sobrescribe en sitio
        std::fs::copy(std::env::current_exe()?, &dest)
    });
    if let Err(e) = res {
        eprintln!("No se pudo instalar en {}: {e} (¿está corriendo? prueba `rusty-hosts stop`)", dest.display());
        std::process::exit(1);
    }
    println!("Instalado en {}", dest.display());
    if !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|p| p == dir) {
        if cfg!(windows) {
            println!("Agrega {} al PATH de tu usuario (Configuración > Variables de entorno).", dir.display());
        } else {
            println!("Agrega {} a tu PATH, p. ej.: export PATH=\"$HOME/.local/bin:$PATH\"", dir.display());
        }
    }
    println!("Uso: rusty-hosts --background");
    std::process::exit(0)
}

fn running(pid: u32) -> bool {
    #[cfg(unix)]
    let out = system::cmd("ps").args(["-p", &pid.to_string(), "-o", "comm="]).output();
    #[cfg(windows)]
    let out = system::cmd("tasklist").args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"]).output();
    out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().contains("rusty-hosts"))
}

/// `stop`: detiene la instancia en segundo plano y limpia la config DNS del sistema (pide permisos si hay algo que borrar).
fn stop() -> ! {
    let pid = std::fs::read_to_string(config::pidfile()).ok().and_then(|s| s.trim().parse::<u32>().ok());
    let Some(pid) = pid.filter(|p| running(*p)) else {
        eprintln!("Rusty Hosts no está corriendo.");
        std::process::exit(1);
    };
    #[cfg(unix)]
    let _ = system::cmd("kill").arg(pid.to_string()).status();
    #[cfg(windows)]
    let _ = system::cmd("taskkill").args(["/PID", &pid.to_string(), "/F"]).status();
    for _ in 0..30 {
        if !running(pid) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = std::fs::remove_file(config::pidfile());
    system::remove_resolvers(&system::our_resolvers());
    println!("Rusty Hosts detenido.");
    std::process::exit(0)
}

/// `enable` / `disable`: inicio automático al iniciar sesión (LaunchAgent, XDG autostart o clave Run).
fn autostart(on: bool) -> ! {
    // Preferir la copia instalada: el binario de target/ desaparece con `cargo clean`.
    let installed = config::bin_dir().join(config::bin_name());
    let exe = if installed.exists() { installed } else { std::env::current_exe().expect("current_exe") };
    match system::set_autostart(on, &exe) {
        Ok(f) if on => println!("Inicio automático activado ({}). Se iniciará en tu próximo inicio de sesión.", f.display()),
        Ok(_) => println!("Inicio automático desactivado."),
        Err(e) => {
            eprintln!("No se pudo configurar el inicio automático: {e}");
            std::process::exit(1);
        }
    }
    std::process::exit(0)
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("stop") => stop(),
        Some("enable") => autostart(true),
        Some("disable") => autostart(false),
        Some("--background") => background(),
        Some("--install") => install(),
        _ => {}
    }
    // Una sola instancia: el DNS local ocupa un puerto fijo.
    if std::net::UdpSocket::bind(("127.0.0.1", net::DNS_PORT)).is_err() {
        eprintln!("Rusty Hosts ya está corriendo (o el puerto DNS {} está en uso).", net::DNS_PORT);
        std::process::exit(1);
    }
    #[cfg(target_os = "linux")]
    system::ensure_low_ports();
    #[cfg(windows)]
    {
        // Binario de consola (para que los subcomandos impriman); en modo app se suelta la consola.
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn FreeConsole() -> i32;
        }
        unsafe { FreeConsole() };
    }
    let _ = std::fs::create_dir_all(config::dir());
    let _ = std::fs::write(config::pidfile(), std::process::id().to_string());
    let cfg = Config::load();
    // Lo que haya de una sesión anterior (cierre brusco) es huérfano: ningún DNS nuestro lo respalda.
    system::remove_resolvers(&system::our_resolvers());
    if let Err(e) = net::ca_init(&cfg.tld) {
        system::notify(&format!("No se pudo preparar la CA local: {e}"));
    }
    let routes: Routes = Default::default();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.spawn({
        let r = routes.clone();
        async move {
            if let Err(e) = net::serve_tls(r).await {
                let by = net::port443_owner().map(|o| format!(" Lo ocupa {o}.")).unwrap_or_default();
                system::notify(&format!("Proxy HTTPS no disponible (puerto 443 ocupado): {e}.{by}"));
            }
        }
    });
    rt.spawn({
        let r = routes.clone();
        async move {
            if let Err(e) = net::serve_dns(r).await {
                system::notify(&format!("DNS local no disponible: {e}"));
            }
        }
    });

    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    let proxy = event_loop.create_proxy();

    let p = proxy.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e| {
        let _ = p.send_event(Ev::Menu(e));
    })));
    let (p1, p2) = (proxy.clone(), proxy.clone());
    detect::watch(
        move |d| {
            let _ = p1.send_event(Ev::New(d));
        },
        move |port| {
            let _ = p2.send_event(Ev::Gone(port));
        },
    );

    let mut app = App {
        cfg,
        routes,
        proxy,
        active: HashMap::new(),
        resolvers: HashSet::new(),
        live: HashSet::new(),
        pending: VecDeque::new(),
        popup: None,
        settings: None,
        tray: None,
    };

    event_loop.run(move |event, target, flow| {
        let _keep_runtime = &rt;
        *flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                #[cfg(target_os = "macos")]
                {
                    // Menú de app mínimo para que Cmd+C/V funcionen en los campos de texto.
                    let bar = Menu::new();
                    let a = Submenu::with_items("Rusty Hosts", true, &[&PredefinedMenuItem::quit(None)]).unwrap();
                    let e = Submenu::with_items(
                        "Edit",
                        true,
                        &[
                            &PredefinedMenuItem::undo(None),
                            &PredefinedMenuItem::redo(None),
                            &PredefinedMenuItem::separator(),
                            &PredefinedMenuItem::cut(None),
                            &PredefinedMenuItem::copy(None),
                            &PredefinedMenuItem::paste(None),
                            &PredefinedMenuItem::select_all(None),
                        ],
                    )
                    .unwrap();
                    let _ = bar.append_items(&[&a, &e]);
                    bar.init_for_nsapp();

                }

                let builder = TrayIconBuilder::new();
                #[cfg(target_os = "macos")]
                let builder = builder.with_icon_templated(tray_icon());
                #[cfg(not(target_os = "macos"))]
                let builder = builder.with_icon(tray_icon());
                app.tray = Some(
                    builder
                        .with_tooltip("Rusty Hosts")
                        .build()
                        .unwrap(),
                );
                app.rebuild_menu();
            }
            Event::UserEvent(ev) => {
                if app.handle(ev, target) {
                    *flow = ControlFlow::Exit;
                }
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, window_id, .. } => app.window_closed(window_id),
            _ => {}
        }
    });
}
