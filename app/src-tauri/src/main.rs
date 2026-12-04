// Compute Substrate Node, the app: runs the `csd` node that ships inside it, on this computer, with no
// terminal. It keeps the node's data in the app's own folder, starts it when the app opens and stops
// it cleanly when the app closes. The window shows how far the node has synced; apps on this
// computer (and web pages in its browser) can use the node at http://127.0.0.1:8789.
//
// The node is the same program an operator builds from this repository. The app only starts it,
// with these arguments, and watches it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

const RPC: &str = "127.0.0.1:8789";
const P2P: &str = "/ip4/0.0.0.0/tcp/17999";
const BOOTNODES: &str = include_str!("../../bootnodes.txt");
// How long a clean stop may take before the node is killed. The node flushes its database on the
// way out. A stop during its startup rebuild (below) doesn't wait: the node would finish the
// rebuild before stopping, and every start rebuilds from scratch anyway, so nothing is lost.
const STOP_WAIT: Duration = Duration::from_secs(120);

#[derive(Clone, Serialize, Default)]
struct State {
    /// starting | running | elsewhere | stopping | stopped | failed
    phase: String,
    message: String,
    /// how far a rebuild has got, 0..1, when the node says how many blocks it replays
    progress: Option<f64>,
    rpc: String,
    datadir: String,
}

#[derive(Default)]
struct Node {
    child: Mutex<Option<Child>>,
    state: Mutex<State>,
    stopping: Mutex<bool>,
    log: Mutex<LogWatch>,
}

// What the node is doing while it starts, read from its log as the log grows. Each time it starts,
// the node rebuilds its copy of the network's state from the blocks it already has, before it
// answers anyone, so nothing half-written can carry over: one `[tip] set_tip` line per block, after
// a `[reorg] recovery fallback` line (and, from newer nodes, a line with the number of blocks).
#[derive(Default)]
struct LogWatch {
    path: PathBuf,
    pos: u64,
    rebuilding: bool,
    replayed: u64,
    total: Option<u64>,
}

impl LogWatch {
    fn new(path: PathBuf) -> Self {
        LogWatch { path, ..Default::default() }
    }

    fn update(&mut self) {
        let Ok(mut f) = File::open(&self.path) else { return };
        if f.seek(SeekFrom::Start(self.pos)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        if f.take(16 << 20).read_to_end(&mut buf).is_err() {
            return;
        }
        // only whole lines; the rest is read next time
        let Some(end) = buf.iter().rposition(|&b| b == b'\n') else { return };
        self.pos += end as u64 + 1;
        for line in String::from_utf8_lossy(&buf[..end]).lines() {
            if line.starts_with("[reorg] recovery fallback: rebuilding") {
                self.rebuilding = true;
                self.replayed = 0;
                self.total = None;
            } else if let Some(n) = line.strip_prefix("[reorg] rebuild: replaying ") {
                self.total = n.split(' ').next().and_then(|n| n.parse().ok());
            } else if self.rebuilding && line.starts_with("[tip] set_tip:") {
                self.replayed += 1;
            }
        }
    }

    fn rebuilding(&self) -> bool {
        self.rebuilding && self.total.map_or(true, |t| self.replayed < t)
    }

    fn fraction(&self) -> Option<f64> {
        self.total.filter(|&t| t > 0).map(|t| self.replayed as f64 / t as f64)
    }

    fn progress(&self) -> String {
        match self.total {
            Some(t) if t > 0 => format!("Block {} of {} ({}%).", group(self.replayed), group(t), self.replayed * 100 / t),
            _ => format!("{} blocks so far.", group(self.replayed)),
        }
    }
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl Node {
    fn set(&self, phase: &str, message: impl Into<String>) {
        let mut s = self.state.lock().unwrap();
        s.phase = phase.into();
        s.message = message.into();
        s.progress = None;
    }
    fn set_rebuild(&self, phase: &str, message: String, w: &LogWatch) {
        self.set(phase, message);
        self.state.lock().unwrap().progress = w.fraction();
    }
}

// The peers a node starts from: the list shipped with the app (bootnodes.txt), and any added in the
// window (added-peers.txt in the data folder). The node is given them all as bootnodes, so it dials
// them at start and again whenever it's short of peers, and never drops them from its book. Once
// connected it learns more and keeps those in its own peers.txt, so these matter mostly for a first
// start, or a start long after the shipped list has gone stale.
const ADDED_PEERS: &str = "added-peers.txt";

fn peer_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn bootnodes(dir: &Path) -> String {
    let added = fs::read_to_string(dir.join(ADDED_PEERS)).unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    peer_lines(BOOTNODES)
        .chain(peer_lines(&added))
        .filter(|l| valid_peer(l))
        .filter(|l| seen.insert(l.to_string()))
        .collect::<Vec<_>>()
        .join(",")
}

// A peer's full address as the node takes it: /ip4, /ip6 or /dns… with a TCP port, ending in its
// /p2p/ id. Only the characters an address has, so nothing else reaches the node's arguments.
fn valid_peer(a: &str) -> bool {
    let parts: Vec<&str> = a.split('/').collect();
    parts.len() == 7
        && parts[0].is_empty()
        && matches!(parts[1], "ip4" | "ip6" | "dns" | "dns4" | "dns6")
        && !parts[2].is_empty()
        && parts[2].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
        && parts[3] == "tcp"
        && parts[4].parse::<u16>().map_or(false, |p| p > 0)
        && parts[5] == "p2p"
        && parts[6].len() >= 46
        && parts[6].len() <= 64
        && parts[6].chars().all(|c| c.is_ascii_alphanumeric())
}

// The node program, next to the app's own executable (that's where the installer puts it)
fn node_binary() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("no folder for the app")?;
    let name = if cfg!(windows) { "csd.exe" } else { "csd" };
    let p = dir.join(name);
    if p.exists() { Ok(p) } else { Err(format!("The node program is missing from the app ({}).", p.display())) }
}

#[allow(unused_mut)]
fn command(bin: &Path) -> Command {
    let mut c = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

// The last lines the node wrote, for a message when it stops on its own
fn tail(log: &Path, n: usize) -> String {
    let Ok(f) = File::open(log) else { return String::new() };
    let lines: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn port_in_use(addr: &str) -> bool {
    TcpListener::bind(addr).is_err()
}

fn answers(addr: &str) -> bool {
    let a: SocketAddr = addr.parse().unwrap();
    TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok()
}

fn start(app: &tauri::AppHandle, node: &Arc<Node>) -> Result<(), String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?.join("node");
    fs::create_dir_all(&dir).map_err(|e| format!("Can't create the data folder {}: {e}", dir.display()))?;
    {
        let mut s = node.state.lock().unwrap();
        s.rpc = format!("http://{RPC}");
        s.datadir = dir.display().to_string();
    }

    // Another node already on this computer (an operator's, or a second copy of the app): use it
    // rather than fight it for the port.
    if port_in_use(RPC) {
        if answers(RPC) {
            node.set("elsewhere", "Another node is already running on this computer. Showing that one.");
            return Ok(());
        }
        return Err(format!("Something else is using {RPC}, the address the node needs."));
    }

    let bin = node_binary()?;

    // Genesis, made here by the node itself: it's deterministic, so there's no file to download or trust
    let genesis = dir.join("genesis.bin");
    if !genesis.exists() {
        let out = command(&bin)
            .arg("genesis")
            .arg("--out")
            .arg(&genesis)
            .output()
            .map_err(|e| format!("Can't run the node program: {e}"))?;
        if !out.status.success() {
            return Err(format!("Making the genesis block failed: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }

    // Its log, one file per run (the previous run's is kept beside it)
    let log = dir.join("node.log");
    if log.exists() {
        let _ = fs::rename(&log, dir.join("node.previous.log"));
    }
    let out = File::create(&log).map_err(|e| e.to_string())?;
    let err = out.try_clone().map_err(|e| e.to_string())?;

    let mut c = command(&bin);
    c.arg("node")
        .arg("--datadir").arg(dir.join("db"))
        .arg("--rpc").arg(RPC)
        .arg("--genesis").arg(&genesis)
        .arg("--p2p-listen").arg(P2P)
        .arg("--rpc-allow-any-origin")
        .arg("--stop-on-stdin-close");
    let boot = bootnodes(&dir);
    if !boot.is_empty() {
        c.arg("--bootnodes").arg(boot);
    }
    // stdin stays open for as long as the app wants the node running; closing it stops the node
    let child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| format!("Can't start the node: {e}"))?;
    *node.child.lock().unwrap() = Some(child);
    *node.log.lock().unwrap() = LogWatch::new(log.clone());
    node.set("starting", "");

    // Watch it: running once its RPC answers; a message if it stops without being asked to
    let n = node.clone();
    let handle = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(500));
        let mut guard = n.child.lock().unwrap();
        let Some(child) = guard.as_mut() else { return };
        match child.try_wait() {
            Ok(Some(status)) => {
                *guard = None;
                drop(guard);
                if !*n.stopping.lock().unwrap() {
                    n.set("failed", format!("The node stopped ({status}).\n\n{}", tail(&log, 12)));
                    let _ = handle.emit("node-changed", ());
                }
                return;
            }
            Ok(None) => {
                drop(guard);
                let phase = n.state.lock().unwrap().phase.clone();
                if phase == "starting" {
                    if answers(RPC) {
                        n.set("running", "");
                        let _ = handle.emit("node-changed", ());
                    } else {
                        let mut w = n.log.lock().unwrap();
                        w.update();
                        if w.rebuilding() {
                            n.set_rebuild("starting", format!(
                                "Each time it starts, your node rebuilds its copy of the network from the blocks it already has, so nothing half-written carries over. Leave the app open until it's done.\n\n{}",
                                w.progress()
                            ), &w);
                            let _ = handle.emit("node-changed", ());
                        }
                    }
                }
            }
            Err(_) => return,
        }
    });
    Ok(())
}

// A clean stop: close the node's stdin and wait for it to flush and exit; kill it only if it hangs
fn stop(node: &Node) {
    *node.stopping.lock().unwrap() = true;
    let child = node.child.lock().unwrap().take();
    let Some(mut child) = child else { return };
    node.set("stopping", "Stopping the node…");
    drop(child.stdin.take());
    let t = Instant::now();
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            node.set("stopped", "");
            return;
        }
        let mut w = node.log.lock().unwrap();
        w.update();
        if w.rebuilding() || t.elapsed() >= STOP_WAIT {
            break;
        }
        drop(w);
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    node.set("stopped", "");
}

// ── Commonplace, from this computer ─────────────────────────────────────────
// The app carries a release of Commonplace (app/commonplace.json pins which, by its IPFS address)
// and serves it here, on this computer only, so it opens with no website in between. It's one
// example of an app on the network; it reads through this computer's own node.
pub const LOCAL_SITE: &str = "127.0.0.1:8790";

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "woff" => "font/woff",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

// ── What a site may reach ───────────────────────────────────────────────────
// A site opened here may load from itself, from this computer (other .localhost sites, a local
// model), from the network's doors, and from the outside services it lists in its own doorway.json
// ({"connect": ["https://arweave.net", ...]}), which anyone can read. Anything else, an ad network
// or a tracker, the browser refuses. For now the rule only reports (Content-Security-Policy-Report-
// Only): what it would have refused is noted (see Settings) and nothing is blocked yet.
fn allowed_source(h: &str) -> bool {
    let Some(rest) = h.strip_prefix("https://") else { return false };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.split_once(':') { Some((a, b)) => (a, Some(b)), None => (rest, None) };
    !host.is_empty() && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*')
        && (!host.contains('*') || (host.starts_with("*.") && !host[2..].contains('*')))
        && port.map_or(true, |p| !p.is_empty() && p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()))
}

fn site_policy(root: &Path) -> String {
    let mut hosts: Vec<String> = doors();
    let listed: Vec<String> = fs::read_to_string(root.join("doorway.json")).ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v["connect"].as_array().cloned())
        .unwrap_or_default().iter().filter_map(|v| v.as_str()).filter(|h| allowed_source(h))
        .take(64).map(|h| h.trim_end_matches('/').to_ascii_lowercase()).collect();
    hosts.extend(listed);
    format!("default-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' data: blob: http://localhost:* http://127.0.0.1:* http://*.localhost:* {}; report-uri /.doorway/csp", hosts.join(" "))
}

// What the rule would have refused, per site: kept to show in Settings, and in csp.log
static REPORTED: std::sync::OnceLock<Mutex<std::collections::BTreeSet<(String, String)>>> = std::sync::OnceLock::new();
fn reported() -> &'static Mutex<std::collections::BTreeSet<(String, String)>> { REPORTED.get_or_init(Default::default) }

#[tauri::command]
fn outside_reports() -> Vec<(String, String)> {
    reported().lock().unwrap().iter().cloned().collect()
}

// Serves a folder at `addr`, on this computer only. `root` can change while it runs (a name that
// points to a newer site keeps its address). Only files inside the folder, nothing else.
fn serve_dir(server: tiny_http::Server, root: Arc<Mutex<PathBuf>>) {
    for req in server.incoming_requests() {
        let r = root.lock().unwrap().clone();
        respond_from(req, &r);
    }
}

// One request, answered from a site's folder: /about from about.html, a folder from its index.html,
// anything missing from the site's own 404.html. Nothing outside the folder.
fn respond_from(req: tiny_http::Request, root: &Path) {
    {
        let path = req.url().split(['?', '#']).next().unwrap_or("/").to_string();
        let Ok(root) = root.canonicalize() else {
            let _ = req.respond(tiny_http::Response::from_data(b"not found".to_vec()).with_status_code(404));
            return;
        };
        let rel = path.trim_start_matches('/');
        let rel = percent_decode(rel);
        let mut file = root.join(if rel.is_empty() { "index.html".to_string() } else { rel.clone() });
        if file.is_dir() {
            file = file.join("index.html");
        } else if !file.exists() && !rel.is_empty() && !rel.rsplit('/').next().unwrap_or("").contains('.') {
            // /about served from about.html, as static sites are usually built
            file = root.join(format!("{rel}.html"));
        }
        let inside = |f: &Path| f.canonicalize().map(|f| f.starts_with(&root) && f.is_file()).unwrap_or(false);
        let (file, status) = if inside(&file) {
            (Some(file), 200)
        } else if inside(&root.join("404.html")) {
            (Some(root.join("404.html")), 404)
        } else {
            (None, 404)
        };
        let resp = match file.and_then(|f| fs::read(&f).ok().map(|b| (f, b))) {
            Some((f, bytes)) => {
                let kind = mime(&f.to_string_lossy());
                let r = tiny_http::Response::from_data(bytes)
                    .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], kind.as_bytes()).unwrap())
                    .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-cache"[..]).unwrap())
                    .with_status_code(status);
                if kind.starts_with("text/html") {
                    r.with_header(tiny_http::Header::from_bytes(&b"Content-Security-Policy-Report-Only"[..], site_policy(&root).as_bytes()).unwrap())
                } else { r }
            }
            None => tiny_http::Response::from_data(b"not found".to_vec()).with_status_code(404),
        };
        let _ = req.respond(resp);
    }
}

// ── Every site at its own name: http://<name>.localhost ─────────────────────
// Browsers send every name ending in .localhost to this computer, by their own rule: no DNS, no
// certificate, and they treat it as a secure origin (wallets, passkeys, crypto all work). Each
// <name>.localhost is an origin of its own, so sites can't read each other's storage or keys. So a
// .csd name opens at http://<name>.localhost: found through this computer's own node, its bytes
// from any door, checked here, shown by the browser. Nobody else is asked anything.
//
// One server answers every name, on port 80 when this computer allows it (so the address has no
// number), else on 8800. A name not opened yet: the window looks it up and fetches it while the
// browser waits on a page that reloads itself.
static NAMES_PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

fn names_origin(name: &str) -> String {
    match NAMES_PORT.get().copied().unwrap_or(8800) {
        80 => format!("http://{name}.localhost"),
        p => format!("http://{name}.localhost:{p}"),
    }
}

fn name_of_host(host: &str) -> Option<String> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h.to_string()).unwrap_or(h);
    let name = h.strip_suffix(".localhost")?.trim_end_matches(".csd").to_string();
    let ok = !name.is_empty() && name.len() <= 32 && !name.starts_with('-') && !name.ends_with('-')
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    ok.then_some(name)
}

// What the app carries that isn't a name, at <it>.doorway.localhost: an address no name can have (a
// name has no dot in it), so nothing registered later can ever be shown in its place. Laft is there:
// a Laft program is opened by its own address (laft:82bce85f85b7) in this app's own copy of Laft, and
// no site is asked for it. Gives the folder it's served from, and what it's called when it asks to
// write (not a name either: names are lowercase).
fn carried_of_host(host: &str) -> Option<(&'static str, &'static str)> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h.to_string()).unwrap_or(h);
    match h.as_str() {
        "laft.doorway.localhost" => Some(("laft", "Laft")),
        _ => None,
    }
}

// A site's address as a host: a CIDv1 fits in one label of a web address (at most 63 characters)
fn site_of_host(host: &str) -> Option<String> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h.to_string()).unwrap_or(h);
    let label = h.strip_suffix(".localhost")?;
    (label.len() <= 63 && valid_cid(label)).then(|| label.to_string())
}

// Sites opened by their address, so they're kept here though no name points to them
const ADDRESSES: &str = "addresses.json";
fn opened_by_address(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(ADDRESSES)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn route_address(app: &tauri::AppHandle, req: tiny_http::Request, cid: String) {
    if req.url().starts_with("/.doorway/") {
        let host = req.headers().iter().find(|h| h.field.equiv("Host")).map(|h| h.value.as_str().to_string()).unwrap_or_else(|| format!("{cid}.localhost"));
        return doorway_request(app, req, cid.clone(), host);
    }
    let Ok(dir) = sites_dir(app) else { return };
    let root = Some(dir.join(&cid)).filter(|r| r.join("index.html").is_file())
        .or_else(|| (carried_cid().as_deref() == Some(cid.as_str())).then(|| app.path().resource_dir().ok().map(|d| d.join("commonplace"))).flatten());
    match root {
        // a kept copy of a page: served with the conversation beside it (talk.js, Doorway's own,
        // never part of the copy)
        Some(r) if r.join("kept.json").is_file() && matches!(req.url().split(['?', '#']).next(), Some("/" | "/index.html")) => {
            let html = fs::read_to_string(r.join("index.html")).unwrap_or_default();
            let tag = "<script src=\"/.doorway/talk.js\" defer></script>";
            let html = match html.to_ascii_lowercase().rfind("</body>") {
                Some(at) => format!("{}{tag}{}", &html[..at], &html[at..]),
                None => format!("{html}{tag}"),
            };
            let _ = req.respond(tiny_http::Response::from_string(html)
                .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap())
                .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-cache"[..]).unwrap()));
        }
        Some(r) => respond_from(req, &r),
        None => {
            // ask the window to fetch it (from the doors, checked against this address)
            let _ = app.emit("want-site", cid.clone());
            let _ = req.respond(tiny_http::Response::from_string(waiting_page(&format!("{}…", &cid[..12])))
                .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap())
                .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap()));
        }
    }
}

// A site fetched by its address, put in place; its address on this computer
#[tauri::command]
fn site_ready(app: tauri::AppHandle, cid: String) -> Result<String, String> {
    if !valid_cid(&cid) || cid.len() > 63 {
        return Err("bad site address".into());
    }
    let dir = sites_dir(&app)?;
    let part = dir.join(format!("{cid}.part"));
    let done = dir.join(&cid);
    if part.is_dir() {
        let _ = fs::remove_dir_all(&done);
        fs::rename(&part, &done).map_err(|e| e.to_string())?;
    }
    let mut list = opened_by_address(&dir);
    if !list.contains(&cid) {
        list.push(cid.clone());
        let _ = fs::write(dir.join(ADDRESSES), serde_json::to_string_pretty(&list).unwrap());
    }
    Ok(format!("{}/", names_origin(&cid)))
}

#[tauri::command]
fn address_url(cid: String) -> Result<String, String> {
    if !valid_cid(&cid) || cid.len() > 63 {
        return Err("bad site address".into());
    }
    Ok(format!("{}/", names_origin(&cid)))
}

fn waiting_page(name: &str) -> String {
    format!(r#"<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{name}</title><meta http-equiv="refresh" content="2"><style>body{{font:16px/1.5 -apple-system,system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;color:#555}}</style><p>Opening <b>{name}</b>…</p>"#)
}

fn serve_names(app: tauri::AppHandle) {
    // Port 80, so the address has no number. macOS lets an ordinary app use it only when listening
    // on every address, not on 127.0.0.1 alone, so that's tried too, and anything not from this
    // computer is turned away (route_name). Else 8800, on this computer only.
    let tries: [(&str, u16); 3] = [("127.0.0.1", 80), ("0.0.0.0", 80), ("127.0.0.1", 8800)];
    let Some((host, port, server)) = tries.into_iter().find_map(|(h, p)| tiny_http::Server::http((h, p)).ok().map(|s| (h, p, s))) else {
        eprintln!("[names] can't listen on port 80 or 8800");
        return;
    };
    let _ = NAMES_PORT.set(port);
    // browsers may reach *.localhost over IPv6 too
    if let Ok(v6) = tiny_http::Server::http((if host == "0.0.0.0" { "::" } else { "::1" }, port)) {
        let app = app.clone();
        std::thread::spawn(move || for req in v6.incoming_requests() { route_name(&app, req) });
    }
    for req in server.incoming_requests() {
        route_name(&app, req);
    }
}

fn route_name(app: &tauri::AppHandle, req: tiny_http::Request) {
    // this computer only, however the server listens
    if !req.remote_addr().is_some_and(|a| a.ip().is_loopback() || a.ip().to_canonical().is_loopback()) {
        let _ = req.respond(tiny_http::Response::empty(403));
        return;
    }
    let host = req.headers().iter().find(|h| h.field.equiv("Host")).map(|h| h.value.as_str().to_string()).unwrap_or_default();
    // a site by its own address, <cid>.localhost: a link no change of name can take away
    if let Some(cid) = site_of_host(&host) {
        return route_address(app, req, cid);
    }
    // what the app carries itself, at an address no name can have
    if let Some((folder, called)) = carried_of_host(&host) {
        if req.url().starts_with("/.doorway/") {
            return doorway_request(app, req, called.to_string(), host);
        }
        match app.path().resource_dir().ok().map(|d| d.join(folder)).filter(|r| r.join("index.html").is_file()) {
            Some(r) => respond_from(req, &r),
            None => { let _ = req.respond(tiny_http::Response::from_string("This copy of Doorway doesn't carry that.").with_status_code(404)); }
        }
        return;
    }
    let Some(name) = name_of_host(&host) else {
        let _ = req.respond(tiny_http::Response::from_string("Open a name as http://<name>.localhost").with_status_code(404));
        return;
    };
    if req.url().starts_with("/.doorway/") {
        return doorway_request(app, req, name, host);
    }
    // a name opened in this app: its site; else the Commonplace this app carries, for "commonplace"
    let root = app.state::<Sites>().served.lock().unwrap().get(&name).map(|(_, r)| r.lock().unwrap().clone())
        .filter(|r| r.join("index.html").is_file())
        .or_else(|| carried_site(app, &name));
    let answer = app.state::<Sites>().answers.lock().unwrap().get(&name).cloned();
    match (root, answer) {
        (Some(r), _) => respond_from(req, &r),
        (None, Some(NameAnswer::Go(url))) => {
            let _ = req.respond(tiny_http::Response::empty(302).with_header(tiny_http::Header::from_bytes(&b"Location"[..], url.as_bytes()).unwrap()));
        }
        (None, Some(NameAnswer::Why(why, again, detail))) => {
            let esc = why.replace('&', "&amp;").replace('<', "&lt;");
            // something that sorts itself out (a site on its way to the doors, a node catching up):
            // the page asks again by itself
            let (refresh, mut more) = if again { (r#"<meta http-equiv="refresh" content="20">"#, "<br><small>This page tries again by itself.</small>".to_string()) } else { ("", String::new()) };
            if !detail.is_empty() { more += &format!(r#"<details style="margin-top:18px;font-size:12px;color:#999"><summary>Details</summary>{}</details>"#, detail.replace('&', "&amp;").replace('<', "&lt;")); }
            let _ = req.respond(tiny_http::Response::from_string(format!(r#"<!doctype html><meta charset="utf-8"><title>{name}</title>{refresh}<style>body{{font:16px/1.5 -apple-system,system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;color:#555;padding:0 24px;text-align:center}}</style><p>{esc}{more}</p>"#))
                .with_status_code(404)
                .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap()));
            // asked again later: the name may have been registered or pointed somewhere since
            app.state::<Sites>().answers.lock().unwrap().remove(&name);
        }
        (None, None) => {
            // ask the window to look the name up and fetch its site
            let _ = app.emit("want-name", name.clone());
            let _ = req.respond(tiny_http::Response::from_string(waiting_page(&name))
                .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap())
                .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap()));
        }
    }
}

// ── One key for every site ──────────────────────────────────────────────────
// Doorway keeps one key, so a person has one balance and one backup, not one per site. A site opened
// through Doorway asks at its own address:
//   GET  /.doorway/key    -> {"address"}: the key's address
//   POST /.doorway/write  {"app", "fee"} -> {"txid"}: shown in the window, signed once allowed
//   POST /.doorway/prove  {"authHash"} -> {"pubKey","sig"}: that the key controls its address, for
//                         buying CSD with USDC (CSD can only be delivered to it)
//   POST /.doorway/add    -> {"ok"}: Doorway's window comes forward with its way to add CSD by card
//   POST /.doorway/live   {"topic", "pub"} -> {"pub","until","sig"}: lets a key the page made for the
//                         visit speak for this one on that topic's live channel (the doors', where
//                         what's said isn't kept) for a day; shown in the window, unless the person
//                         has said this site needn't ask. Nothing is written or spent
// A POST must come from the site's own page (its Origin is its own address, and it's JSON, which
// another page can't send without asking first), so no site can ask in another's name. The window
// does the signing; the key never leaves this computer, and never reaches a site.
#[derive(Default)]
struct Asks {
    next: std::sync::atomic::AtomicU64,
    waiting: Mutex<std::collections::HashMap<u64, std::sync::mpsc::Sender<Result<serde_json::Value, String>>>>,
}

fn wallet_file(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_data_dir().map_err(|e| e.to_string())?.join("wallet.json"))
}

fn wallet_address(app: &tauri::AppHandle) -> Option<String> {
    let j: serde_json::Value = serde_json::from_str(&fs::read_to_string(wallet_file(app).ok()?).ok()?).ok()?;
    j["address"].as_str().filter(|a| a.len() == 42 && a.starts_with("0x")).map(str::to_string)
}

fn json_response(status: u16, v: serde_json::Value) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_data(serde_json::to_vec(&v).unwrap())
        .with_status_code(status)
        .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
        .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap())
}

fn doorway_request(app: &tauri::AppHandle, mut req: tiny_http::Request, name: String, host: String) {
    use tiny_http::Method::*;
    let path = req.url().split('?').next().unwrap_or("").to_string();
    fn header(r: &tiny_http::Request, k: &'static str) -> Option<String> {
        r.headers().iter().find(|h| h.field.equiv(k)).map(|h| h.value.as_str().to_string())
    }
    match (req.method().clone(), path.as_str()) {
        (Get, "/.doorway/key") => {
            let r = match wallet_address(app) {
                Some(a) => json_response(200, serde_json::json!({ "address": a })),
                None => json_response(404, serde_json::json!({ "error": "Doorway has no key yet." })),
            };
            let _ = req.respond(r);
        }
        (Get, "/.doorway/talk.js") => {
            let _ = req.respond(tiny_http::Response::from_string(include_str!("talk.js"))
                .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/javascript; charset=utf-8"[..]).unwrap())
                .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-cache"[..]).unwrap()));
        }
        (Post, "/.doorway/write") | (Post, "/.doorway/prove") | (Post, "/.doorway/talk") | (Post, "/.doorway/live") => {
            // a conversation only beside a kept copy of a page
            if path.ends_with("talk") && !sites_dir(app).map(|d| d.join(&name).join("kept.json").is_file()).unwrap_or(false) {
                let _ = req.respond(json_response(404, serde_json::json!({ "error": "Conversations are beside kept pages." })));
                return;
            }
            let own = header(&req, "Origin").is_some_and(|o| o.eq_ignore_ascii_case(&format!("http://{host}")));
            let json = header(&req, "Content-Type").is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"));
            if !own || !json {
                let _ = req.respond(json_response(403, serde_json::json!({ "error": "Only the site's own page can ask." })));
                return;
            }
            let mut body = Vec::new();
            if req.as_reader().take(16_385).read_to_end(&mut body).is_err() || body.len() > 16_384 {
                let _ = req.respond(json_response(400, serde_json::json!({ "error": "That ask is too large." })));
                return;
            }
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(&body) else {
                let _ = req.respond(json_response(400, serde_json::json!({ "error": "That ask isn't JSON." })));
                return;
            };
            let asks = app.state::<Arc<Asks>>().inner().clone();
            let id = asks.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let (tx, rx) = std::sync::mpsc::channel();
            asks.waiting.lock().unwrap().insert(id, tx);
            let kind = if path.ends_with("prove") { "prove" } else if path.ends_with("talk") { "talk" } else if path.ends_with("live") { "live" } else { "write" };
            let _ = app.emit("site-ask", serde_json::json!({ "id": id, "site": name, "kind": kind, "body": body }));
            std::thread::spawn(move || {
                let answer = rx.recv_timeout(Duration::from_secs(300)).unwrap_or_else(|_| Err("Nobody answered in Doorway.".into()));
                asks.waiting.lock().unwrap().remove(&id);
                let r = match answer {
                    Ok(v) => json_response(200, v),
                    Err(e) => json_response(403, serde_json::json!({ "error": e })),
                };
                let _ = req.respond(r);
            });
        }
        // what the site rule would have refused (the browser reports it): noted, never acted on
        (Post, "/.doorway/csp") => {
            let mut body = Vec::new();
            let _ = req.as_reader().take(16_384).read_to_end(&mut body);
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let r = if v["csp-report"].is_object() { &v["csp-report"] } else if v[0]["body"].is_object() { &v[0]["body"] } else { &v };
            let blocked = r["blocked-uri"].as_str().or(r["blockedURL"].as_str()).unwrap_or("");
            // just where it went (scheme and host), not the whole address
            if let Some(origin) = blocked.split_once("://").map(|(sc, rest)| format!("{sc}://{}", rest.split(['/', '?', '#']).next().unwrap_or(""))) {
                let mut seen = reported().lock().unwrap();
                if seen.len() < 500 && seen.insert((name.clone(), origin.clone())) {
                    if let Ok(dir) = app.path().app_data_dir() {
                        use std::io::Write;
                        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(dir.join("csp.log")) {
                            let _ = writeln!(f, "{name}\t{origin}");
                        }
                    }
                }
            }
            let _ = req.respond(tiny_http::Response::empty(204));
        }
        // a site short of CSD: Doorway's window comes forward with its way to add some (by card).
        // Nothing is signed or spent; the person decides there. Only the site's own page may ask.
        (Post, "/.doorway/add") => {
            let own = header(&req, "Origin").is_some_and(|o| o.eq_ignore_ascii_case(&format!("http://{host}")));
            if !own {
                let _ = req.respond(json_response(403, serde_json::json!({ "error": "Only the site's own page can ask." })));
                return;
            }
            show_main(app);
            let _ = app.emit_to("main", "open-add", serde_json::json!({ "site": name }));
            let _ = req.respond(json_response(200, serde_json::json!({ "ok": true })));
        }
        (Options, _) => {
            let _ = req.respond(tiny_http::Response::empty(204));
        }
        _ => {
            let _ = req.respond(json_response(404, serde_json::json!({ "error": "Doorway answers /.doorway/key, /.doorway/write, /.doorway/prove, /.doorway/live and /.doorway/add." })));
        }
    }
}

#[tauri::command]
fn answer_ask(asks: tauri::State<'_, Arc<Asks>>, id: u64, ok: Option<serde_json::Value>, error: Option<String>) {
    if let Some(tx) = asks.waiting.lock().unwrap().remove(&id) {
        let _ = tx.send(ok.ok_or_else(|| error.unwrap_or_else(|| "Declined in Doorway.".into())));
    }
}

// What the key file holds for (key, address, secret), given what it held before
fn wallet_json(key: &str, address: &str, secret: Option<&str>, had: Option<&serde_json::Value>) -> Result<serde_json::Value, String> {
    let key = key.trim().to_ascii_lowercase();
    let address = address.trim().to_ascii_lowercase();
    let hex = |s: &str, n: usize| s.len() == n + 2 && s.starts_with("0x") && s[2..].chars().all(|c| c.is_ascii_hexdigit());
    if !hex(&key, 64) || !hex(&address, 40) {
        return Err("That isn't a key.".into());
    }
    let secret = match secret.map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) if hex(&s, 64) => Some(s),
        Some(_) => return Err("That isn't a key.".into()),
        None => had
            .filter(|h| h.get("key").and_then(|k| k.as_str()) == Some(key.as_str()))
            .and_then(|h| h.get("secret").and_then(|s| s.as_str()))
            .filter(|s| hex(s, 64))
            .map(str::to_string),
    };
    Ok(match secret {
        Some(s) => serde_json::json!({ "key": key, "address": address, "secret": s }),
        None => serde_json::json!({ "key": key, "address": address }),
    })
}

// The key itself, for the window alone (a site can't call commands; it only reaches the server above)
#[tauri::command]
fn wallet_get(app: tauri::AppHandle) -> Option<serde_json::Value> {
    serde_json::from_str(&fs::read_to_string(wallet_file(&app).ok()?).ok()?).ok()
}

// `secret`: the 32 bytes letters hang on (resolver/src/wallet.ts), kept beside the key. Given none
// for the key the file already holds, the secret it holds stays: a write that only knows the key
// must never lose it.
#[tauri::command]
fn wallet_set(app: tauri::AppHandle, key: String, address: String, secret: Option<String>) -> Result<(), String> {
    let file = wallet_file(&app)?;
    let had: Option<serde_json::Value> = fs::read_to_string(&file).ok().and_then(|s| serde_json::from_str(&s).ok());
    let kept = wallet_json(&key, &address, secret.as_deref(), had.as_ref())?;
    fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
    // the old one, if any, is kept beside it: replacing a key must never lose the one before
    if file.exists() {
        let _ = fs::copy(&file, file.with_file_name(format!("wallet-{}.json", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))));
    }
    let tmp = file.with_extension("part");
    fs::write(&tmp, serde_json::to_vec_pretty(&kept).unwrap()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &file).map_err(|e| e.to_string())
}

// ── The small approval window ───────────────────────────────────────────────
// A site's ask is decided in the main window's script (allowed without asking, or not); when the
// person has to decide, it shows here, small and on top, and the answer goes back to the main window.
#[derive(Default)]
struct AskShown(Mutex<Option<serde_json::Value>>);
// whether Doorway's own window was in front when a site asked: if not, answering hands the screen
// back to the browser instead of bringing Doorway's window up with the approval
#[derive(Default)]
struct AskFromMain(Mutex<bool>);

// async: on Windows, building a window inside a synchronous command deadlocks (the new window
// waits on the main thread, which is busy running the command), so the approval came up blank and
// Doorway froze
#[tauri::command]
async fn show_ask(app: tauri::AppHandle, shown: tauri::State<'_, AskShown>, from: tauri::State<'_, AskFromMain>, ask: serde_json::Value) -> Result<(), String> {
    let main_in_front = app.get_webview_window("main").map(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false)).unwrap_or(false);
    // a second ask while one shows keeps what was true when the first came
    if shown.0.lock().unwrap().is_none() { *from.0.lock().unwrap() = main_in_front; }
    // asked from a site while Doorway's window sits behind: that window steps away first. On a Mac,
    // showing the approval would otherwise bring every open Doorway window forward with it (after
    // the first approval hid the app, its main window still counts as open). The Dock or the menu
    // bar opens it again.
    if !main_in_front {
        if let Some(m) = app.get_webview_window("main") { let _ = m.hide(); }
    }
    *shown.0.lock().unwrap() = Some(ask.clone());
    if let Some(w) = app.get_webview_window("ask") {
        let _ = app.emit_to("ask", "ask-show", ask);
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return Ok(());
    }
    tauri::WebviewWindowBuilder::new(&app, "ask", tauri::WebviewUrl::App("ask.html".into()))
        .title("Doorway")
        .inner_size(400.0, 260.0)
        .resizable(false)
        .minimizable(false)
        .maximizable(false)
        .always_on_top(true)
        .center()
        .focused(true)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn ask_current(shown: tauri::State<'_, AskShown>) -> Option<serde_json::Value> {
    shown.0.lock().unwrap().clone()
}

#[tauri::command]
fn ask_reply(app: tauri::AppHandle, shown: tauri::State<'_, AskShown>, from: tauri::State<'_, AskFromMain>, reply: serde_json::Value) {
    *shown.0.lock().unwrap() = None;
    // short of CSD and asked to add some: Doorway's window comes forward, with the way to add it
    let add = reply.get("add").and_then(|v| v.as_bool()).unwrap_or(false);
    let _ = app.emit_to("main", "ask-reply", reply);
    if let Some(w) = app.get_webview_window("ask") {
        let _ = w.hide();
    }
    if add { show_main(&app); return; }
    // asked from a site: back to the site. On a Mac, showing the approval brought all of Doorway
    // forward, so Doorway as a whole steps back (its window comes again from the menu bar)
    if !*from.0.lock().unwrap() {
        #[cfg(target_os = "macos")]
        { let _ = app.hide(); }
        #[cfg(not(target_os = "macos"))]
        if let Some(m) = app.get_webview_window("main") { if m.is_focused().unwrap_or(false) { let _ = m.minimize(); } }
    }
}

// ── Adding CSD by card ──────────────────────────────────────────────────────
// A Stripe checkout that sells USDC on Ethereum, sent to the Ethereum address of Doorway's own key;
// Doorway's window then trades it for CSD on the open market (resolver/src/buy.ts). Asked from here
// rather than the window, which can't call Stripe's endpoint from its own origin.
const ONRAMP: &str = "https://crypto.link.com/agents/create_session";

#[tauri::command]
async fn buy_link(address: String, amount: f64, currency: String) -> Result<String, String> {
    if !(address.len() == 42 && address.starts_with("0x") && address[2..].chars().all(|c| c.is_ascii_hexdigit())) {
        return Err("bad address".into());
    }
    if !(2.0..=300.0).contains(&amount) { return Err("The amount is 2 to 300.".into()); }
    let currency = if currency == "eur" { "eur" } else { "usd" };
    tauri::async_runtime::spawn_blocking(move || {
        let amount = format!("{:.2}", amount);
        let r = ureq::post(ONRAMP).timeout(Duration::from_secs(30)).send_form(&[
            ("destination_currency", "usdc"),
            ("destination_network", "ethereum"),
            ("source_amount", amount.as_str()),
            ("source_currency", currency),
            ("wallet_addresses[ethereum]", address.as_str()),
        ]);
        let body: serde_json::Value = match r {
            Ok(r) => r.into_json().map_err(|e| e.to_string())?,
            Err(ureq::Error::Status(code, r)) => {
                let j: serde_json::Value = r.into_json().unwrap_or_default();
                let why = j["error"]["message"].as_str().unwrap_or("").to_string();
                return Err(format!("Stripe didn't make a payment page ({code}{}{why}).", if why.is_empty() { "" } else { ": " }));
            }
            Err(e) => return Err(format!("Couldn't reach Stripe: {e}")),
        };
        body["redirect_url"].as_str().or(body["url"].as_str()).map(String::from).ok_or_else(|| "Stripe didn't make a payment page.".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

// ── Living in the menu bar ──────────────────────────────────────────────────
// Doorway runs in the background: closing its window hides it, and the menu bar icon (the tray on
// Windows) opens it again or quits. The icon can be turned off in Settings; opening Doorway again
// then shows the window.
const NO_TRAY: &str = "no-tray";
const FIRST_RUN_DONE: &str = "first-run-done";

fn show_main(app: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    { let _ = app.show(); }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn quit(app: &tauri::AppHandle) {
    let node = app.state::<Arc<Node>>().inner().clone();
    if node.child.lock().unwrap().is_none() {
        app.exit(0);
        return;
    }
    // the node stops cleanly first, and the window says so while it does
    show_main(app);
    node.set("stopping", "Stopping the node…");
    let _ = app.emit("node-changed", ());
    let handle = app.clone();
    std::thread::spawn(move || {
        stop(&node);
        handle.exit(0);
    });
}

fn data_flag(app: &tauri::AppHandle, name: &str) -> Option<PathBuf> {
    app.path().app_data_dir().ok().map(|d| d.join(name))
}

fn make_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let open = MenuItem::with_id(app, "open", "Open Doorway", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Doorway", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit_item])?;
    let mut b = TrayIconBuilder::with_id("doorway").tooltip("Doorway").menu(&menu).show_menu_on_left_click(cfg!(target_os = "macos"));
    // a plain doorway, drawn in the menu bar's own color on macOS; the app's icon on Windows
    if cfg!(target_os = "macos") {
        if let Ok(icon) = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png")) {
            b = b.icon(icon).icon_as_template(true);
        }
    } else if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.on_menu_event(|app, e| match e.id.as_ref() {
        "open" => show_main(app),
        "quit" => quit(app),
        _ => {}
    })
    .on_tray_icon_event(|tray, e| {
        // on Windows a click opens the window; the menu is on the right button
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            if !cfg!(target_os = "macos") {
                show_main(tray.app_handle());
            }
        }
    })
    .build(app)?;
    let on = !data_flag(app, NO_TRAY).is_some_and(|f| f.exists());
    if let Some(t) = app.tray_by_id("doorway") {
        let _ = t.set_visible(on);
    }
    Ok(())
}

#[tauri::command]
fn tray_shown(app: tauri::AppHandle) -> bool {
    !data_flag(&app, NO_TRAY).is_some_and(|f| f.exists())
}

#[tauri::command]
fn set_tray(app: tauri::AppHandle, on: bool) -> Result<(), String> {
    let f = data_flag(&app, NO_TRAY).ok_or("no data folder")?;
    if on { let _ = fs::remove_file(&f); } else { fs::write(&f, b"").map_err(|e| e.to_string())?; }
    if let Some(t) = app.tray_by_id("doorway") {
        let _ = t.set_visible(on);
    }
    Ok(())
}

#[tauri::command]
fn quit_app(app: tauri::AppHandle) {
    quit(&app);
}

// The first launch: Doorway starts at login from then on (it can be switched off in Settings),
// and the window opens a site in the browser to show it working. True only the first time.
#[tauri::command]
fn first_run(app: tauri::AppHandle) -> bool {
    let Some(f) = data_flag(&app, FIRST_RUN_DONE) else { return false };
    if f.exists() {
        return false;
    }
    let _ = fs::create_dir_all(f.parent().unwrap());
    let _ = fs::write(&f, b"");
    use tauri_plugin_autostart::ManagerExt;
    let _ = app.autolaunch().enable();
    true
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn serve_site(root: PathBuf) {
    match tiny_http::Server::http(LOCAL_SITE) {
        Ok(server) => serve_dir(server, Arc::new(Mutex::new(root))),
        Err(e) => eprintln!("[site] can't serve Commonplace on {LOCAL_SITE}: {e}"),
    }
}

// ── Sites of .csd names ─────────────────────────────────────────────────────
// A name whose profile points to a site (contenthash ipfs://<CIDv1>) opens from this computer too.
// The window downloads the site from IPFS and checks every block against the address the name
// points to (resolver/src/site.ts); the app keeps the checked files (sites/<cid>/) and serves each
// name on a port of its own, from http://localhost:8801 up. A port per name keeps sites apart: each
// is its own origin, with its own storage and logins, and keeps it when the name points to a
// newer site. Your normal browser opens it, so wallets and everything else work as on any website.
const FIRST_SITE_PORT: u16 = 8801;

#[derive(Default)]
struct Sites {
    // name -> (port, folder being served)
    served: Mutex<std::collections::HashMap<String, (u16, Arc<Mutex<PathBuf>>)>>,
    // name -> what <name>.localhost answers when the name has no site here: a link to go to, or why not
    answers: Mutex<std::collections::HashMap<String, NameAnswer>>,
}

#[derive(Clone)]
enum NameAnswer {
    Go(String),
    // why it can't open, and whether that may pass by itself
    // and what each source said, folded away (for working out what went wrong)
    Why(String, bool, String),
}

#[derive(serde::Deserialize, Serialize)]
struct SiteEntry {
    port: u16,
    cid: String,
}

fn sites_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_data_dir().map_err(|e| e.to_string())?.join("sites"))
}

fn valid_cid(c: &str) -> bool {
    c.len() >= 50 && c.len() <= 100 && c.starts_with('b') && c.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
}

fn load_site_map(dir: &Path) -> std::collections::BTreeMap<String, SiteEntry> {
    fs::read_to_string(dir.join("sites.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

// Serve `name` from sites/<cid>/ at its own port (the one it had before, if it can)
fn serve_name(dir: &Path, sites: &Sites, name: &str, cid: &str) -> Result<u16, String> {
    let folder = dir.join(cid);
    let mut served = sites.served.lock().unwrap();
    let mut map = load_site_map(dir);
    // the name has moved on to another site: the one it pointed to before goes, unless something
    // else still needs it (another name, the Commonplace the app carries, or a heart)
    if let Some(old) = map.get(name).map(|e| e.cid.clone()).filter(|o| o != cid) {
        let needed = map.iter().any(|(n, e)| n != name && e.cid == old)
            || carried_cid().as_deref() == Some(old.as_str())
            || helping_map(dir).get(&old).copied().unwrap_or(false)
            || opened_by_address(dir).contains(&old);
        if !needed {
            let _ = fs::remove_dir_all(dir.join(&old));
            let _ = fs::remove_file(dir.join(format!("{old}.car")));
        }
    }
    if let Some((port, root)) = served.get(name) {
        *root.lock().unwrap() = folder;
        let port = *port;
        map.insert(name.to_string(), SiteEntry { port, cid: cid.to_string() });
        let _ = fs::write(dir.join("sites.json"), serde_json::to_string_pretty(&map).unwrap());
        return Ok(port);
    }
    let used: std::collections::HashSet<u16> = served.values().map(|(p, _)| *p).chain(map.iter().filter(|(n, _)| n.as_str() != name).map(|(_, e)| e.port)).collect();
    let mut port = map.get(name).map(|e| e.port).unwrap_or(0);
    let mut server = None;
    if port != 0 {
        server = tiny_http::Server::http(("127.0.0.1", port)).ok();
    }
    if server.is_none() {
        port = (FIRST_SITE_PORT..FIRST_SITE_PORT + 1000)
            .filter(|p| !used.contains(p))
            .find(|&p| { server = tiny_http::Server::http(("127.0.0.1", p)).ok(); server.is_some() })
            .ok_or("No free port for the site.")?;
    }
    let root = Arc::new(Mutex::new(folder));
    let r = root.clone();
    let server = server.unwrap();
    std::thread::spawn(move || serve_dir(server, r));
    served.insert(name.to_string(), (port, root));
    map.insert(name.to_string(), SiteEntry { port, cid: cid.to_string() });
    let _ = fs::write(dir.join("sites.json"), serde_json::to_string_pretty(&map).unwrap());
    Ok(port)
}

#[tauri::command]
fn site_kept(app: tauri::AppHandle, cid: String) -> bool {
    // a site kept before the app kept .car files is downloaded once more, for its .car
    let Ok(d) = sites_dir(&app) else { return false };
    valid_cid(&cid)
        && d.join(&cid).join("index.html").is_file()
        && d.join(format!("{cid}.car")).exists()
}

// One checked file of a site, as raw bytes; headers x-cid and x-path (percent-encoded) say which.
// Files go into sites/<cid>.part/ until site_open moves the whole site into place.
#[tauri::command]
fn site_put(app: tauri::AppHandle, request: tauri::ipc::Request<'_>) -> Result<(), String> {
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err("expected the file's bytes".into()) };
    let h = |k: &str| request.headers().get(k).and_then(|v| v.to_str().ok()).map(str::to_string).ok_or(format!("missing {k}"));
    let cid = h("x-cid")?;
    let path = percent_decode(&h("x-path")?);
    if !valid_cid(&cid) {
        return Err("bad site address".into());
    }
    let parts: Vec<&str> = path.split('/').collect();
    if path.is_empty() || parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains('\\') || p.contains(':')) {
        return Err("bad file name".into());
    }
    let file = sites_dir(&app)?.join(format!("{cid}.part")).join(&path);
    fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
    fs::write(&file, bytes).map_err(|e| e.to_string())
}

// Puts a downloaded site in place (if one was just sent) and serves `name` from it; returns its address
#[tauri::command]
fn site_open(app: tauri::AppHandle, sites: tauri::State<'_, Sites>, name: String, cid: String) -> Result<String, String> {
    if !valid_cid(&cid) || name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err("bad name or site address".into());
    }
    let dir = sites_dir(&app)?;
    let part = dir.join(format!("{cid}.part"));
    let done = dir.join(&cid);
    if part.is_dir() {
        let _ = fs::remove_dir_all(&done);
        fs::rename(&part, &done).map_err(|e| e.to_string())?;
    }
    if !done.join("index.html").is_file() {
        return Err("The site isn't here yet.".into());
    }
    serve_name(&dir, &sites, &name, &cid)?;
    Ok(format!("{}/", names_origin(&name)))
}

// At start: serve every name opened before, so its address keeps working
fn serve_known_sites(app: &tauri::AppHandle, sites: &Sites) {
    let Ok(dir) = sites_dir(app) else { return };
    for (name, e) in load_site_map(&dir) {
        if dir.join(&e.cid).join("index.html").is_file() {
            let _ = serve_name(&dir, sites, &name, &e.cid);
        }
    }
}


// ── Helping keep sites up: the doors ─────────────────────────────────────────
// Most home and mobile connections can't be reached from outside, so this computer can't serve the
// sites it has to others directly. Doors can: public nodes that also run a site store (csd-sites),
// which keep the sites .csd names point to and serve them to anyone. This app keeps each site it
// opens as a .car, reads sites from the doors first, and gives every site it has to any door that
// lacks it, over connections it makes itself, so it works from behind any router. So a site whose
// author opens it once in the app reaches the doors, and stays up with nobody's own server. Whoever
// downloads a site still checks every block against the address its name points to.
//
// The doors it knows: app/doors.txt, shipped with it. Anyone can run one (docs/public-node.md).
const DOORS: &str = include_str!("../../doors.txt");
// Which sites this app passes on: each is its owner's choice. Off for a site someone opens (a name
// can point anywhere, and passing a site on is helping publish it), on for the Commonplace the app
// carries. sites/helping.json: cid -> on.
const HELPING: &str = "helping.json";

#[derive(Clone, Serialize)]
struct KeptSite {
    cid: String,
    names: Vec<String>,
    helping: bool,
    carried: bool,
    // what the site calls itself: its <title>, and its icon as a data: URL
    title: Option<String>,
    icon: Option<String>,
    // whether its files are unpacked here (a site published here before Doorway kept them has
    // only its .car)
    files: bool,
    // when this computer got it (its .car's time), in seconds: which of several versions is newest
    at: u64,
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

// A site's own title and icon, read from its files: <title>, then the icon its index.html names
// (<link rel="icon"> or apple-touch-icon), then the usual file names
fn site_face(dir: &Path) -> (Option<String>, Option<String>) {
    let html = fs::read_to_string(dir.join("index.html")).unwrap_or_default();
    let lower = html.to_ascii_lowercase();
    let title = lower.find("<title").and_then(|i| lower[i..].find('>').map(|j| i + j + 1))
        .and_then(|a| lower[a..].find("</title>").map(|b| html[a..a + b].trim().to_string()))
        .map(|t| t.replace("&amp;", "&").replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">"))
        .filter(|t| !t.is_empty() && t.len() < 120);
    let mut hrefs: Vec<String> = Vec::new();
    for tag in lower.match_indices("<link").map(|(i, _)| i) {
        let end = lower[tag..].find('>').map(|e| tag + e).unwrap_or(lower.len());
        let t = &lower[tag..end];
        if !(t.contains("apple-touch-icon") || t.contains("\"icon\"") || t.contains("shortcut icon") || t.contains("rel=icon")) {
            continue;
        }
        if let Some(h) = t.find("href=").map(|h| h + 5) {
            let q = t.as_bytes().get(h).copied().unwrap_or(b' ');
            let v = if q == b'"' || q == b'\'' { &html[tag + h + 1..tag + h + 1 + t[h + 1..].find(q as char).unwrap_or(0)] } else { &html[tag + h..tag + h + t[h..].find(|c: char| c.is_whitespace() || c == '>').unwrap_or(t.len() - h)] };
            // apple-touch-icon first: it's the large, square one
            if t.contains("apple-touch-icon") { hrefs.insert(0, v.to_string()) } else { hrefs.push(v.to_string()) }
        }
    }
    hrefs.extend(["apple-touch-icon.png", "icon.png", "favicon.png", "favicon.svg", "icon.svg", "favicon.ico"].map(String::from));
    let root = dir.canonicalize().ok();
    let icon = hrefs.iter().find_map(|h| {
        let h = h.split(['?', '#']).next().unwrap_or("");
        if h.is_empty() || h.contains("://") || h.starts_with("data:") || h.contains("..") { return None; }
        let p = dir.join(h.trim_start_matches("./").trim_start_matches('/')).canonicalize().ok()?;
        if !root.as_ref().is_some_and(|r| p.starts_with(r)) { return None; }
        let bytes = fs::read(&p).ok().filter(|b| !b.is_empty() && b.len() <= 300_000)?;
        let mime = match p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
            "png" => "image/png", "svg" => "image/svg+xml", "ico" => "image/x-icon", "jpg" | "jpeg" => "image/jpeg", "webp" => "image/webp", "gif" => "image/gif", _ => return None,
        };
        Some(format!("data:{mime};base64,{}", b64(&bytes)))
    });
    (title, icon)
}

// The sites the app carries, served under their names until a name is opened (then the name's own
// site wins): Commonplace, and Compute Substrate's front page (home/), opened on the first launch
fn carried_site(app: &tauri::AppHandle, name: &str) -> Option<PathBuf> {
    let folder = match name { "commonplace" => "commonplace", "computesubstrate" => "home", _ => return None };
    app.path().resource_dir().ok().map(|d| d.join(folder)).filter(|r| r.join("index.html").is_file())
}

#[tauri::command]
fn name_url(name: String) -> Result<String, String> {
    name_of_host(&format!("{name}.localhost")).map(|n| format!("{}/", names_origin(&n))).ok_or("not a name".into())
}

// The release of Commonplace the app carries (app/commonplace.json), whose .car ships beside it
fn carried_cid() -> Option<String> {
    let j: serde_json::Value = serde_json::from_str(include_str!("../../commonplace.json")).ok()?;
    j["cid"].as_str().filter(|c| valid_cid(c)).map(str::to_string)
}

fn car_file(app: &tauri::AppHandle, cid: &str) -> Option<PathBuf> {
    if !valid_cid(cid) {
        return None;
    }
    let p = sites_dir(app).ok()?.join(format!("{cid}.car"));
    if p.is_file() {
        return Some(p);
    }
    if Some(cid) == carried_cid().as_deref() {
        let p = app.path().resource_dir().ok()?.join("commonplace.car");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn helping_map(dir: &Path) -> std::collections::BTreeMap<String, bool> {
    fs::read_to_string(dir.join(HELPING)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

#[tauri::command]
fn doors() -> Vec<String> {
    peer_lines(DOORS).filter(|l| l.starts_with("https://") && !l.contains(char::is_whitespace)).map(|l| l.trim_end_matches('/').to_string()).collect()
}

// The sites this app keeps: each one opened by name, and its Commonplace
#[tauri::command]
fn kept_sites(app: tauri::AppHandle, sites: tauri::State<'_, Sites>) -> Vec<KeptSite> {
    let Ok(dir) = sites_dir(&app) else { return vec![] };
    let help = helping_map(&dir);
    let names = load_site_map(&dir);
    let carried = carried_cid();
    // Older versions left behind when a name moved on (before the app cleared them itself): no name
    // points to them, they aren't carried or hearted, and nothing serves them. They go.
    let by_address = opened_by_address(&dir);
    let serving: Vec<PathBuf> = sites.served.lock().unwrap().values().map(|(_, r)| r.lock().unwrap().clone()).collect();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let Some(c) = e.file_name().to_str().and_then(|n| n.strip_suffix(".car")).map(str::to_string) else { continue };
            let orphan = valid_cid(&c) && Some(&c) != carried.as_ref() && !names.values().any(|x| x.cid == c)
                && !by_address.contains(&c)
                && !help.get(&c).copied().unwrap_or(false) && !serving.contains(&dir.join(&c));
            if orphan {
                let _ = fs::remove_dir_all(dir.join(&c));
                let _ = fs::remove_file(e.path());
            }
        }
    }
    let mut cids: Vec<String> = carried.iter().filter(|c| car_file(&app, c).is_some()).cloned().collect();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            if let Some(c) = e.file_name().to_str().and_then(|n| n.strip_suffix(".car")) {
                if valid_cid(c) && !cids.iter().any(|x| x == c) {
                    cids.push(c.to_string());
                }
            }
        }
    }
    cids.into_iter().map(|cid| {
        let is_carried = Some(&cid) == carried.as_ref();
        let folder = if dir.join(&cid).join("index.html").is_file() { Some(dir.join(&cid)) }
            else if is_carried { app.path().resource_dir().ok().map(|d| d.join("commonplace")) } else { None };
        let files = folder.is_some();
        let (title, icon) = folder.map(|f| site_face(&f)).unwrap_or((None, None));
        KeptSite {
            title,
            icon,
            names: names.iter().filter(|(_, e)| e.cid == cid).map(|(n, _)| n.clone()).collect(),
            helping: help.get(&cid).copied().unwrap_or(is_carried),
            carried: is_carried,
            files,
            at: car_file(&app, &cid).and_then(|f| f.metadata().ok()).and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0),
            cid,
        }
    }).collect()
}

#[tauri::command]
fn set_helping(app: tauri::AppHandle, cid: String, on: bool) -> Result<(), String> {
    if !valid_cid(&cid) {
        return Err("bad site address".into());
    }
    let dir = sites_dir(&app)?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut m = helping_map(&dir);
    m.insert(cid, on);
    fs::write(dir.join(HELPING), serde_json::to_string_pretty(&m).unwrap()).map_err(|e| e.to_string())
}

// Forget a site: its files, its .car, and the names that opened it. (The Commonplace the app
// carries can't be forgotten, only no longer passed on.)
#[tauri::command]
fn forget_site(app: tauri::AppHandle, cid: String) -> Result<(), String> {
    if !valid_cid(&cid) {
        return Err("bad site address".into());
    }
    let dir = sites_dir(&app)?;
    let _ = fs::remove_dir_all(dir.join(&cid));
    let _ = fs::remove_file(dir.join(format!("{cid}.car")));
    let mut map = load_site_map(&dir);
    map.retain(|_, e| e.cid != cid);
    let _ = fs::write(dir.join("sites.json"), serde_json::to_string_pretty(&map).unwrap());
    let mut list = opened_by_address(&dir);
    list.retain(|c| *c != cid);
    let _ = fs::write(dir.join(ADDRESSES), serde_json::to_string_pretty(&list).unwrap());
    let mut h = helping_map(&dir);
    h.remove(&cid);
    let _ = fs::write(dir.join(HELPING), serde_json::to_string_pretty(&h).unwrap());
    Ok(())
}

// A checked site's .car, as raw bytes (header x-cid), kept beside its files
#[tauri::command]
fn site_keep_car(app: tauri::AppHandle, request: tauri::ipc::Request<'_>) -> Result<(), String> {
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else { return Err("expected the site's bytes".into()) };
    let cid = request.headers().get("x-cid").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !valid_cid(&cid) {
        return Err("bad site address".into());
    }
    let dir = sites_dir(&app)?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{cid}.car.part"));
    fs::write(&tmp, bytes).and_then(|_| fs::rename(&tmp, dir.join(format!("{cid}.car")))).map_err(|e| e.to_string())
}

// A site's .car, to give to a door
#[tauri::command(async)]
fn site_car(app: tauri::AppHandle, cid: String) -> Result<tauri::ipc::Response, String> {
    let p = car_file(&app, &cid).ok_or("This app doesn't have that site.")?;
    Ok(tauri::ipc::Response::new(fs::read(p).map_err(|e| e.to_string())?))
}

// What <name>.localhost should answer for a name with no site: a link (`go`), or why there's nothing
#[tauri::command]
fn name_answer(sites: tauri::State<'_, Sites>, name: String, go: Option<String>, why: Option<String>, again: Option<bool>, detail: Option<String>) -> Result<(), String> {
    let a = match (go, why) {
        (Some(u), _) if u.starts_with("https://") || u.starts_with("http://localhost") || u.starts_with("http://127.0.0.1") => NameAnswer::Go(u),
        (_, Some(w)) => NameAnswer::Why(w, again.unwrap_or(false), detail.unwrap_or_default().chars().take(2000).collect()),
        _ => return Err("nothing to answer".into()),
    };
    sites.answers.lock().unwrap().insert(name, a);
    Ok(())
}

#[tauri::command]
fn site_url(node: Option<String>) -> String {
    // localhost rather than 127.0.0.1: browsers treat it as a secure origin, which wallets and
    // passkeys need. Reading goes through this computer's own node, or until it has caught up, a
    // door (an https address; Commonplace checks everything it reads either way).
    format!("{}/?node={}", names_origin("commonplace"), url_encode(&reading_node(node.as_deref())))
}

// A Laft program by its own address (laft:82bce85f85b7): where this app's own Laft shows it, reading
// through this computer's node (or a door, until the node has caught up; Laft checks everything it
// reads either way). `id` is the start of the program's id; with none, Laft's front page.
#[tauri::command]
fn laft_url(node: Option<String>, id: Option<String>) -> Result<String, String> {
    let id = id.unwrap_or_default().trim().to_ascii_lowercase();
    let id = id.strip_prefix("0x").unwrap_or(&id).to_string();
    if !(id.is_empty() || ((8..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_hexdigit()))) {
        return Err("That isn't a program's address.".into());
    }
    let at = if id.is_empty() { String::new() } else { format!("#{id}") };
    Ok(format!("{}/?node={}{at}", names_origin("laft.doorway"), url_encode(&reading_node(node.as_deref()))))
}

// the node handed to Commonplace: an https door, or else this computer's own
fn reading_node(node: Option<&str>) -> String {
    let own = format!("http://{RPC}");
    match node.map(|n| n.trim().trim_end_matches('/')) {
        Some(n) if n == own => own,
        Some(n) if n.starts_with("https://") && n.len() < 200 && n[8..].chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) && !n[8..].is_empty() => n.to_string(),
        _ => own,
    }
}

fn url_encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[tauri::command]
fn node_state(node: tauri::State<'_, Arc<Node>>) -> State {
    node.state.lock().unwrap().clone()
}

#[tauri::command]
fn open_data_folder(app: tauri::AppHandle, node: tauri::State<'_, Arc<Node>>) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let dir = node.state.lock().unwrap().datadir.clone();
    app.opener().open_path(dir, None::<&str>).map_err(|e| e.to_string())
}

// off the main thread: a clean stop can take a while, and the window keeps updating meanwhile
#[tauri::command(async)]
fn restart(app: tauri::AppHandle, node: tauri::State<'_, Arc<Node>>) -> Result<(), String> {
    let node = node.inner().clone();
    stop(&node);
    *node.stopping.lock().unwrap() = false;
    start(&app, &node).map_err(|e| { node.set("failed", e.clone()); e })
}

// Adds a peer from the window: kept in added-peers.txt, then the node restarts to dial it
// off the main thread: a clean stop can take a while, and the window keeps updating meanwhile
#[tauri::command(async)]
fn add_peer(app: tauri::AppHandle, node: tauri::State<'_, Arc<Node>>, addr: String) -> Result<String, String> {
    let addr = addr.trim().to_string();
    if !valid_peer(&addr) {
        return Err("That isn't a peer's address. It looks like /ip4/1.2.3.4/tcp/17999/p2p/12D3Koo…".into());
    }
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?.join("node");
    let path = dir.join(ADDED_PEERS);
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    if peer_lines(&text).any(|l| l == addr) || peer_lines(BOOTNODES).any(|l| l == addr) {
        return Ok("Your node already knows that peer.".into());
    }
    if text.is_empty() {
        text.push_str("# Peers added in the app's window, one per line. The node dials these at every start.\n");
    }
    text.push_str(&addr);
    text.push('\n');
    fs::write(&path, text).map_err(|e| format!("Can't save it: {e}"))?;
    let node = node.inner().clone();
    if node.state.lock().unwrap().phase == "elsewhere" {
        return Ok("Saved. The app's own node will use it when it runs.".into());
    }
    stop(&node);
    *node.stopping.lock().unwrap() = false;
    start(&app, &node).map_err(|e| { node.set("failed", e.clone()); e })?;
    Ok("Added. Your node restarted and is connecting to it.".into())
}

fn main() {
    let node = Arc::new(Node::default());
    let app = tauri::Builder::default()
        // one copy of the app: a second launch (on Windows, how a clicked web+csd: link arrives)
        // hands its link to the running one and quits. It must come first.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        // web+csd:<name> links, registered with the OS: the window looks the name up and opens it
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, None))
        .manage(node.clone())
        .manage(Sites::default())
        .manage(Arc::new(Asks::default()))
        .manage(AskShown::default())
        .manage(AskFromMain::default())
        .invoke_handler(tauri::generate_handler![capture::page_capture, node_state, open_data_folder, restart, site_url, laft_url, add_peer, site_kept, site_put, site_open, kept_sites, set_helping, forget_site, site_keep_car, site_car, doors, name_answer, answer_ask, wallet_get, wallet_set, site_ready, address_url, show_ask, ask_current, ask_reply, tray_shown, set_tray, quit_app, first_run, name_url, buy_link, outside_reports])
        .setup({
            let node = node.clone();
            move |app| {
                // on Linux and Windows the scheme is registered at run time; macOS reads it from the bundle
                #[cfg(any(target_os = "linux", windows))]
                {
                    use tauri_plugin_deep_link::DeepLinkExt;
                    let _ = app.deep_link().register_all();
                }
                if let Err(e) = start(app.handle(), &node) {
                    node.set("failed", e);
                }
                if let Ok(dir) = app.path().resource_dir() {
                    let site = dir.join("commonplace");
                    if site.join("index.html").exists() {
                        std::thread::spawn(move || serve_site(site));
                    }
                }
                serve_known_sites(app.handle(), &app.state::<Sites>());
                // on macOS, a menu bar app: no Dock icon, nothing in the way
                #[cfg(target_os = "macos")]
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                if let Err(e) = make_tray(app.handle()) {
                    eprintln!("[app] no menu bar icon: {e}");
                }
                {
                    let h = app.handle().clone();
                    std::thread::spawn(move || serve_names(h));
                }
                Ok(())
            }
        })
        .on_window_event({
            let node = node.clone();
            move |window, event| {
                // Closing the window keeps Doorway running in the background, in the menu bar; with
                // the icon turned off, closing quits (the node stopping cleanly first). The small
                // approval window closing is a "no".
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let app = window.app_handle();
                    if window.label() == "ask" {
                        api.prevent_close();
                        ask_reply(app.clone(), app.state::<AskShown>(), app.state::<AskFromMain>(), serde_json::json!({ "closed": true }));
                    } else if tray_shown(app.clone()) {
                        api.prevent_close();
                        let _ = window.hide();
                    } else if node.child.lock().unwrap().is_some() {
                        api.prevent_close();
                        quit(app);
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("the app failed to start");

    app.run(move |handle, event| match event {
        // Quit from the menu (Cmd-Q) or the system: the same clean stop before exiting, with the
        // window saying so
        RunEvent::ExitRequested { code: None, api, .. } if node.child.lock().unwrap().is_some() => {
            api.prevent_exit();
            node.set("stopping", "Stopping the node…");
            let _ = handle.emit("node-changed", ());
            let (node, handle) = (node.clone(), handle.clone());
            std::thread::spawn(move || {
                stop(&node);
                handle.exit(0);
            });
        }
        // and if the app ends any other way, still close the node's stdin and wait for it
        RunEvent::Exit => stop(&node),
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_rebuild_from_the_log_as_it_grows() {
        let dir = std::env::temp_dir().join(format!("csd-app-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node.log");
        fs::write(&p, "[tip] set_tip: old=0x00 -> new=0x01\n[reorg] recovery fallback: rebuilding state to tip 0xab\n[reorg] rebuild: replaying 4 blocks\n[tip] set_tip: old=0x00 -> new=0x01\n[tip] set_t").unwrap();
        let mut w = LogWatch::new(p.clone());
        w.update();
        assert!(w.rebuilding());
        assert_eq!((w.replayed, w.total), (1, Some(4)));
        assert_eq!(w.progress(), "Block 1 of 4 (25%).");
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"ip: x\n[tip] set_tip: y\n[tip] set_tip: z\n").unwrap();
        w.update();
        assert_eq!(w.replayed, 4);
        assert!(!w.rebuilding());
        assert_eq!(group(143962), "143,962");
        assert!(peer_lines(BOOTNODES).all(valid_peer));
        assert!(valid_peer("/ip4/1.2.3.4/tcp/17999/p2p/12D3KooWHKcjL8M5snr3GniC8xRtGJGbGhPSdGiqtZNRz6UFj1t3"));
        assert!(valid_peer("/dns4/node.example.org/tcp/17999/p2p/12D3KooWHKcjL8M5snr3GniC8xRtGJGbGhPSdGiqtZNRz6UFj1t3"));
        assert!(!valid_peer("/ip4/1.2.3.4/tcp/17999/p2p/12D3KooWHKcjL8M5snr3GniC8xRtGJGbGhPSdGiqtZNRz6UFj1t3,/ip4/5.6.7.8"));
        assert!(!valid_peer("/ip4/1.2.3.4/tcp/17999"));
        assert!(!valid_peer("--rpc 0.0.0.0:8789"));
    }

    #[test]
    fn the_key_file_keeps_its_secret() {
        let (key, addr, secret) = (format!("0x{}", "ab".repeat(32)), format!("0x{}", "cd".repeat(20)), format!("0x{}", "12".repeat(32)));
        // a key with a secret is kept with it
        let with = wallet_json(&key, &addr, Some(&secret), None).unwrap();
        assert_eq!(with["secret"], secret.as_str());
        assert_eq!(with["key"], key.as_str());
        // a write that only knows the key leaves the secret the file holds for that key
        let again = wallet_json(&key.to_uppercase().replace("0X", "0x"), &addr, None, Some(&with)).unwrap();
        assert_eq!(again["secret"], secret.as_str());
        // another key never inherits it
        let other = wallet_json(&format!("0x{}", "ef".repeat(32)), &addr, None, Some(&with)).unwrap();
        assert!(other.get("secret").is_none());
        // a key file from before there was a secret reads as it always did
        let before = wallet_json(&key, &addr, None, None).unwrap();
        assert!(before.get("secret").is_none());
        // and what isn't a key, or a secret, is refused
        assert!(wallet_json("0x1234", &addr, None, None).is_err());
        assert!(wallet_json(&key, &addr, Some("0x1234"), None).is_err());
    }

    #[test]
    fn commonplace_reads_a_door_or_this_computer() {
        assert_eq!(reading_node(None), "http://127.0.0.1:8789");
        assert_eq!(reading_node(Some("https://csd.aon.network/")), "https://csd.aon.network");
        assert_eq!(reading_node(Some("https://1-2-3-4.sslip.io")), "https://1-2-3-4.sslip.io");
        assert_eq!(reading_node(Some("http://evil.example")), "http://127.0.0.1:8789");
        assert_eq!(reading_node(Some("https://a.b/x?y")), "http://127.0.0.1:8789");
        assert_eq!(url_encode("http://127.0.0.1:8789"), "http%3A%2F%2F127.0.0.1%3A8789");
        // Laft, carried: at an address no name and no site can have, and a program by its own address
        assert_eq!(carried_of_host("laft.doorway.localhost"), Some(("laft", "Laft")));
        assert_eq!(carried_of_host("LAFT.doorway.localhost:8800"), Some(("laft", "Laft")));
        for h in ["laft.localhost", "doorway.localhost", "x.doorway.localhost", "laft.doorway.localhost.evil.example", "laft.doorway.example"] { assert_eq!(carried_of_host(h), None, "{h}"); }
        assert_eq!(name_of_host("laft.doorway.localhost"), None);
        assert_eq!(site_of_host("laft.doorway.localhost"), None);
        assert_eq!(laft_url(None, Some("82bce85f85b7".into())).unwrap(), format!("{}/?node=http%3A%2F%2F127.0.0.1%3A8789#82bce85f85b7", names_origin("laft.doorway")));
        assert_eq!(laft_url(Some("https://door.example".into()), Some("0x82BCE85F85B7".into())).unwrap(), format!("{}/?node=https%3A%2F%2Fdoor.example#82bce85f85b7", names_origin("laft.doorway")));
        assert_eq!(laft_url(None, None).unwrap(), format!("{}/?node=http%3A%2F%2F127.0.0.1%3A8789", names_origin("laft.doorway")));
        for bad in ["82bce", "82bce85f85b7#x", "82bce85f85b7/../x", "82bce85f85b7?node=x", "zzzzzzzzzzzz", "javascript:1", "82bce85f 85b7"] { assert!(laft_url(None, Some(bad.into())).is_err(), "{bad}"); }
    }

    fn get(port: u16, path: &str) -> (u16, String) {
        use std::io::{Read, Write};
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(c, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        let status = out[9..12].parse().unwrap();
        (status, out.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
    }

    #[test]
    fn a_site_reaches_only_what_it_lists() {
        assert!(allowed_source("https://arweave.net"));
        assert!(allowed_source("https://*.aon.network"));
        assert!(allowed_source("https://node2.aon.network:8443/"));
        for bad in ["http://tracker.example", "https://a.com; script-src *", "*", "https://*", "https://a*.com", "'unsafe-inline'", "https://a.com/path"] {
            assert!(!allowed_source(bad), "{bad}");
        }
        let dir = std::env::temp_dir().join(format!("doorway-policy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("doorway.json"), r#"{"connect":["https://arweave.net","https://evil.example; default-src *","http://plain.example"]}"#).unwrap();
        let p = site_policy(&dir);
        assert!(p.contains(" https://arweave.net") && !p.contains("evil") && !p.contains("plain.example"), "{p}");
        assert!(p.starts_with("default-src 'self'") && p.ends_with("report-uri /.doorway/csp"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serves_a_site_and_nothing_outside_it() {
        let dir = std::env::temp_dir().join(format!("csd-site-test-{}", std::process::id()));
        let site = dir.join("site");
        fs::create_dir_all(site.join("docs")).unwrap();
        fs::write(site.join("index.html"), "home").unwrap();
        fs::write(site.join("about.html"), "about").unwrap();
        fs::write(site.join("docs/index.html"), "docs").unwrap();
        fs::write(site.join("a b.txt"), "spaced").unwrap();
        fs::write(dir.join("secret.txt"), "secret").unwrap();
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let root = Arc::new(Mutex::new(site.clone()));
        let r = root.clone();
        std::thread::spawn(move || serve_dir(server, r));
        assert_eq!(get(port, "/"), (200, "home".into()));
        assert_eq!(get(port, "/about"), (200, "about".into()));
        assert_eq!(get(port, "/docs/"), (200, "docs".into()));
        assert_eq!(get(port, "/a%20b.txt"), (200, "spaced".into()));
        assert_eq!(get(port, "/../secret.txt").0, 404);
        assert_eq!(get(port, "/%2e%2e/secret.txt").0, 404);
        assert_eq!(get(port, "/nope").0, 404);
        fs::write(site.join("404.html"), "custom").unwrap();
        assert_eq!(get(port, "/nope"), (404, "custom".into()));
        // a newer site for the same name, same address
        let newer = dir.join("newer");
        fs::create_dir_all(&newer).unwrap();
        fs::write(newer.join("index.html"), "v2").unwrap();
        *root.lock().unwrap() = newer;
        assert_eq!(get(port, "/"), (200, "v2".into()));
        assert!(valid_cid("bafybeifg5gfnjgvl6djmhuk2rpbtkmgylcqn4aybevi6skkinflpbbfs44"));
        assert!(!valid_cid("../bafybeifg5gfnjgvl6djmhuk2rpbtkmgylcqn4aybevi6skkinflpbbfs"));
        assert!(doors().contains(&"https://csd.aon.network".to_string()));
        assert!(doors().iter().all(|d| d.starts_with("https://")));
        assert_eq!(name_of_host("commonplace.localhost"), Some("commonplace".into()));
        assert_eq!(site_of_host("bafybeihhrzjeedodetbaewminhtwiiidheptuqn4zm4pklzvxy6f77vsh4.localhost:8800").as_deref(), Some("bafybeihhrzjeedodetbaewminhtwiiidheptuqn4zm4pklzvxy6f77vsh4"));
        assert_eq!(site_of_host("commonplace.localhost"), None);
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
        let d = std::env::temp_dir().join(format!("doorway-face-{}", std::process::id()));
        fs::create_dir_all(d.join("img")).unwrap();
        fs::write(d.join("index.html"), r#"<html><head><title>My &amp; Site</title><link rel="icon" href="/img/i.png"></head></html>"#).unwrap();
        fs::write(d.join("img/i.png"), [137u8, 80, 78, 71]).unwrap();
        let (t, i) = site_face(&d);
        assert_eq!(t.as_deref(), Some("My & Site"));
        assert_eq!(i.as_deref(), Some("data:image/png;base64,iVBORw=="));
        fs::write(d.join("index.html"), r#"<link rel="icon" href="../../etc/passwd">"#).unwrap();
        assert_eq!(site_face(&d), (None, None));
        fs::remove_dir_all(&d).ok();
        assert_eq!(name_of_host("Guest-Book.localhost:8800"), Some("guest-book".into()));
        assert_eq!(name_of_host("alice.csd.localhost"), Some("alice".into()));
        assert_eq!(name_of_host("localhost:80"), None);
        assert_eq!(name_of_host("evil.com"), None);
        assert_eq!(name_of_host("a.b.localhost"), None);
        assert!(carried_cid().is_some());
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&dir).ok();
    }
}
