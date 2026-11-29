// csd-live: a door's live channel. What's written to the network is kept for good, costs a little,
// and takes a block to land. This is for everything else people say to each other while they're
// there at the same moment: where someone stands, that they're typing, a move before its record has
// settled. A message is said under a topic, signed with the same key that writes records, held here
// for a few seconds, handed to whoever asks in that time, and forgotten. Nothing is written anywhere.
//
//   POST /live/<topic>                    say something:
//                                         {"at", "text", "pub", "sig"} (and "grant", below)
//   GET  /live/<topic>?after=N&wait=S     what's been said under it and is still held (after: only
//                                         what's newer than the "next" an earlier answer gave; wait:
//                                         if there's nothing, hold on up to S seconds for something)
//   GET  /live                            that this door has a live channel, its clock, and its limits
//
// What a message is, and how it's signed (the same curve, key and address as a transaction's):
//   at     the time it was said, in milliseconds (by this door's clock: GET /live gives it)
//   text   what's said: 1 to 256 bytes, no control characters
//   pub    the key that signs it: 33 bytes, compressed secp256k1, as hex
//   sig    64 bytes, compact, low-S, as hex, over
//            sha256d(tagged("CSD_LIVE_V1", len(topic) topic  at  len(text) text  CHAIN_ID_HASH))
//          (tagged as the network's signatures are; lengths and `at` as 8 bytes, little-endian), so a
//          signature here can never be a transaction's, nor the other way round
//   grant  optional: {"pub", "until", "sig"}. A key someone else holds (a wallet's) lets a key made
//          for the visit speak for it under this one topic until a time (seconds), with a signature over
//            sha256d(tagged("CSD_LIVE_GRANT_V1", len(topic) topic  pub-of-the-visit's-key  until  CHAIN_ID_HASH))
//          Then the message is from the granting key's address.
// Whoever reads gets all of that back, so they can check each message themselves: a door can drop
// what's said, but it can't put words in anyone's mouth.
//
// What keeps it from being flooded: each key may say a few things a second under a topic, each
// address a few dozen; a message has to carry this door's time to within half a minute, and be newer
// than the last from the same key, so nothing can be said twice; only so much is held for each key,
// for each topic, and in all, and only so many may wait at once. It checks who signed, and nothing else: whether that key is anyone worth
// listening to is for whoever reads to decide, from what the network itself says about it.
//
// It runs beside a door's node and site store, usually behind the same web server (Caddy). It needs
// nothing from the node. Nothing here is consensus.

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use clap::Parser;
use ripemd::Ripemd160;
use secp256k1::{ecdsa::Signature, Message, PublicKey, SECP256K1};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

// sha256("compute-substrate-mainnet"): src/params/mod.rs
const CHAIN_ID_HASH: [u8; 32] = [
    0x1b, 0x17, 0xc7, 0xb0, 0x4d, 0x05, 0x39, 0x46, 0x74, 0xca, 0x2c, 0x8e, 0x24, 0xf7, 0x43, 0x3e,
    0x25, 0x1a, 0x19, 0x73, 0xca, 0xc2, 0x00, 0x0c, 0x7b, 0x60, 0x96, 0x65, 0x46, 0xe0, 0xb8, 0x75,
];

const MAX_TEXT: usize = 256; // bytes of what's said
const MAX_TOPIC: usize = 64;
const MAX_BODY: usize = 2048;
const SKEW_MS: u64 = 30_000; // how far a message's time may be from this door's clock
const MAX_GRANT_SECS: u64 = 7 * 86_400; // the longest a grant may still have to run
const HELD_PER_KEY: usize = 32; // messages held for one address under one topic
const HELD_PER_TOPIC: usize = 4000;
const HELD_IN_ALL: usize = 100_000; // some tens of megabytes at the very most
const MAX_TOPICS: usize = 20_000;
const MAX_WAIT_SECS: u64 = 25;
const WAITING_IN_ALL: usize = 10_000; // how many may be holding on for something to be said, at once
const WAITING_PER_CALLER: usize = 100; // and from one address on the internet
// how fast: (a second, at most at once)
const KEY_RATE: (f64, f64) = (3.0, 8.0); // one address, under one topic
const SAY_RATE: (f64, f64) = (30.0, 60.0); // one address on the internet (which many people may share), saying
const READ_RATE: (f64, f64) = (60.0, 120.0); // and asking

#[derive(Parser)]
#[command(about = "A door's live channel: short signed messages between people who are there at the same moment, held a few seconds and never written to the network")]
struct Args {
    /// where it answers; usually only this machine, with a web server in front
    #[arg(long, default_value = "127.0.0.1:8796")]
    listen: String,
    /// how long a message is held, in seconds
    #[arg(long, default_value_t = 15)]
    ttl: u64,
    /// answer browsers from any site itself (when no web server in front adds these headers)
    #[arg(long)]
    cors: bool,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn sha256d(b: &[u8]) -> [u8; 32] {
    sha256(&sha256(b))
}
// sha256(sha256(tag) sha256(tag) msg), as the network tags what it signs (src/crypto/mod.rs)
fn tagged(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut b = Vec::with_capacity(64 + msg.len());
    b.extend_from_slice(&t);
    b.extend_from_slice(&t);
    b.extend_from_slice(msg);
    sha256(&b)
}
fn with_len(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_le_bytes());
    out.extend_from_slice(b);
}
/// what a message's signature signs
pub fn said_digest(topic: &str, at: u64, text: &str) -> [u8; 32] {
    let mut m = Vec::with_capacity(56 + topic.len() + text.len());
    with_len(&mut m, topic.as_bytes());
    m.extend_from_slice(&at.to_le_bytes());
    with_len(&mut m, text.as_bytes());
    m.extend_from_slice(&CHAIN_ID_HASH);
    sha256d(&tagged(b"CSD_LIVE_V1", &m))
}
/// what a grant's signature signs: this topic, the key that may speak, and until when
pub fn grant_digest(topic: &str, speaker: &[u8; 33], until: u64) -> [u8; 32] {
    let mut m = Vec::with_capacity(81 + topic.len());
    with_len(&mut m, topic.as_bytes());
    m.extend_from_slice(speaker);
    m.extend_from_slice(&until.to_le_bytes());
    m.extend_from_slice(&CHAIN_ID_HASH);
    sha256d(&tagged(b"CSD_LIVE_GRANT_V1", &m))
}
// a compact, low-S signature by that key over that digest: the checks the node makes of a transaction's
fn signed(digest: &[u8; 32], sig64: &[u8; 64], pub33: &[u8; 33]) -> bool {
    let (Ok(msg), Ok(pk), Ok(sig)) = (Message::from_digest_slice(digest), PublicKey::from_slice(pub33), Signature::from_compact(sig64)) else {
        return false;
    };
    let mut low = sig;
    low.normalize_s();
    low.serialize_compact() == sig.serialize_compact() && SECP256K1.verify_ecdsa(&msg, &sig, &pk).is_ok()
}
fn addr20(pub33: &[u8; 33]) -> [u8; 20] {
    Ripemd160::digest(sha256(pub33)).into()
}
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}
// a topic: letters, digits, and . _ - : (what a record's topic is usually made of), so it sits in an address as it is
fn topic_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= MAX_TOPIC && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

#[derive(Deserialize)]
struct SaidIn {
    at: u64,
    text: String,
    #[serde(rename = "pub")]
    pubkey: String,
    sig: String,
    grant: Option<GrantIn>,
}
#[derive(Deserialize)]
struct GrantIn {
    #[serde(rename = "pub")]
    pubkey: String,
    until: u64,
    sig: String,
}

/// why something wasn't taken
#[derive(Debug, PartialEq)]
pub enum No {
    Topic,
    Shape,
    Text,
    Clock,
    Signature,
    Grant,
    Slow,
    Old,
    Full,
}
impl No {
    fn status(&self) -> StatusCode {
        match self {
            No::Topic | No::Shape | No::Text | No::Clock => StatusCode::BAD_REQUEST,
            No::Signature | No::Grant => StatusCode::FORBIDDEN,
            No::Slow => StatusCode::TOO_MANY_REQUESTS,
            No::Old => StatusCode::CONFLICT,
            No::Full => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
    fn code(&self) -> &'static str {
        match self {
            No::Topic => "topic",
            No::Shape => "shape",
            No::Text => "text",
            No::Clock => "clock",
            No::Signature => "signature",
            No::Grant => "grant",
            No::Slow => "slow",
            No::Old => "old",
            No::Full => "full",
        }
    }
    fn says(&self) -> &'static str {
        match self {
            No::Topic => "A topic is 1 to 64 letters, digits, or . _ - :",
            No::Shape => "A message is {\"at\", \"text\", \"pub\", \"sig\"}.",
            No::Text => "What's said is 1 to 256 bytes, with no control characters.",
            No::Clock => "A message has to carry this door's time, to within half a minute: see \"now\".",
            No::Signature => "The signature doesn't sign this, under this topic, with that key.",
            No::Grant => "The grant doesn't let that key speak under this topic now.",
            No::Slow => "Too much at once. Wait a moment.",
            No::Old => "Something newer from the same key has been said already.",
            No::Full => "This door is holding all it can just now.",
        }
    }
}

struct Held {
    seq: u64,
    from: [u8; 20],
    born: Instant,
    json: Arc<str>,
}
#[derive(Default)]
struct Topic {
    held: VecDeque<Held>,
    // the time on the last message from each address, so nothing's said twice or out of order
    last: HashMap<[u8; 20], (u64, Instant)>,
    wake: Arc<Notify>,
    touched: Option<Instant>,
}
struct Bucket {
    left: f64,
    at: Instant,
}
// may this one go ahead? (each takes one of what's left, which fills again at `rate` a second, up to `most`)
fn allow<K: std::hash::Hash + Eq>(m: &Mutex<HashMap<K, Bucket>>, key: K, (rate, most): (f64, f64), now: Instant) -> bool {
    let mut m = m.lock().unwrap();
    let b = m.entry(key).or_insert(Bucket { left: most, at: now });
    b.left = (b.left + now.saturating_duration_since(b.at).as_secs_f64() * rate).min(most);
    b.at = now;
    if b.left >= 1.0 {
        b.left -= 1.0;
        true
    } else {
        false
    }
}

pub struct Live {
    topics: Mutex<HashMap<String, Topic>>,
    seq: AtomicU64,
    held: AtomicU64,
    waiting: Mutex<(usize, HashMap<IpAddr, usize>)>,
    saying: Mutex<HashMap<IpAddr, Bucket>>,
    asking: Mutex<HashMap<IpAddr, Bucket>>,
    keys: Mutex<HashMap<([u8; 20], String), Bucket>>,
    ttl: Duration,
    cors: bool,
}

impl Live {
    pub fn new(ttl: Duration, cors: bool, now_ms: u64) -> Self {
        // (numbered from the clock, so the numbers readers hold go on making sense after this door restarts)
        Live { topics: Default::default(), seq: AtomicU64::new(now_ms.saturating_mul(1000)), held: AtomicU64::new(0), waiting: Default::default(), saying: Default::default(), asking: Default::default(), keys: Default::default(), ttl, cors }
    }

    /// Take something said. `now`, `now_ms`: this door's clock, both ways of telling it.
    pub fn say(&self, topic: &str, body: &[u8], ip: IpAddr, now: Instant, now_ms: u64) -> Result<u64, No> {
        if !allow(&self.saying, ip, SAY_RATE, now) {
            return Err(No::Slow);
        }
        if !topic_ok(topic) {
            return Err(No::Topic);
        }
        let m: SaidIn = serde_json::from_slice(body).map_err(|_| No::Shape)?;
        let (Some(pub33), Some(sig64)) = (unhex::<33>(&m.pubkey), unhex::<64>(&m.sig)) else {
            return Err(No::Shape);
        };
        if m.text.is_empty() || m.text.len() > MAX_TEXT || m.text.chars().any(|c| c.is_control()) {
            return Err(No::Text);
        }
        if m.at.abs_diff(now_ms) > SKEW_MS {
            return Err(No::Clock);
        }
        if !signed(&said_digest(topic, m.at, &m.text), &sig64, &pub33) {
            return Err(No::Signature);
        }
        // who it's from: the key that signed it, or the key that lets that one speak for it here
        let mut from = addr20(&pub33);
        let mut grant = None;
        if let Some(g) = &m.grant {
            let (Some(gp), Some(gs)) = (unhex::<33>(&g.pubkey), unhex::<64>(&g.sig)) else {
                return Err(No::Shape);
            };
            let now_s = now_ms / 1000;
            if g.until <= now_s || g.until - now_s > MAX_GRANT_SECS || !signed(&grant_digest(topic, &pub33, g.until), &gs, &gp) {
                return Err(No::Grant);
            }
            from = addr20(&gp);
            grant = Some(serde_json::json!({ "pub": hex::encode(gp), "until": g.until, "sig": hex::encode(gs) }));
        }
        let mut topics = self.topics.lock().unwrap();
        // (said already, or older than what has been: turned away before it counts against the key, so
        // nobody can use up someone else's turn by saying their words again)
        if topics.get(topic).and_then(|t| t.last.get(&from)).is_some_and(|(at, _)| m.at <= *at) {
            return Err(No::Old);
        }
        if !allow(&self.keys, (from, topic.to_string()), KEY_RATE, now) {
            return Err(No::Slow);
        }
        if self.held.load(Ordering::Relaxed) as usize >= HELD_IN_ALL {
            return Err(No::Full);
        }
        if !topics.contains_key(topic) && topics.len() >= MAX_TOPICS {
            // (room is made by forgetting a topic nothing's being said under: somebody only waiting there asks again in a moment)
            let Some(idle) = topics.iter().find(|(_, t)| t.held.is_empty()).map(|(k, _)| k.clone()) else {
                return Err(No::Full);
            };
            topics.remove(&idle);
        }
        let t = topics.entry(topic.to_string()).or_default();
        t.last.insert(from, (m.at, now));
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut out = serde_json::json!({ "seq": seq, "from": format!("0x{}", hex::encode(from)), "at": m.at, "text": m.text, "pub": hex::encode(pub33), "sig": hex::encode(sig64) });
        if let Some(g) = grant {
            out["grant"] = g;
        }
        t.held.push_back(Held { seq, from, born: now, json: out.to_string().into() });
        self.held.fetch_add(1, Ordering::Relaxed);
        // only so much is held for one address, and for one topic: the oldest goes
        if t.held.iter().filter(|h| h.from == from).count() > HELD_PER_KEY {
            if let Some(i) = t.held.iter().position(|h| h.from == from) {
                t.held.remove(i);
                self.held.fetch_sub(1, Ordering::Relaxed);
            }
        }
        while t.held.len() > HELD_PER_TOPIC {
            t.held.pop_front();
            self.held.fetch_sub(1, Ordering::Relaxed);
        }
        t.touched = Some(now);
        t.wake.notify_waiters();
        Ok(seq)
    }

    /// What's held under a topic (newer than `after`, if given), oldest first, and the number to ask
    /// after next time. With `stay`, the topic is remembered a while even if nothing's been said under
    /// it, so someone can wait there to be woken.
    pub fn read(&self, topic: &str, after: Option<u64>, now: Instant, stay: bool) -> (Vec<Arc<str>>, u64, Option<Arc<Notify>>) {
        // (a number from further on than this door has got to is from before it was last started: it's
        // answered as if nothing had been had yet)
        let after = after.filter(|a| *a <= self.seq.load(Ordering::Relaxed));
        let mut topics = self.topics.lock().unwrap();
        if stay && !topics.contains_key(topic) && topics.len() < MAX_TOPICS {
            topics.insert(topic.to_string(), Topic { touched: Some(now), ..Default::default() });
        }
        let Some(t) = topics.get_mut(topic) else {
            return (vec![], after.unwrap_or_else(|| self.seq.load(Ordering::Relaxed)), None);
        };
        while t.held.front().is_some_and(|h| now.saturating_duration_since(h.born) > self.ttl) {
            t.held.pop_front();
            self.held.fetch_sub(1, Ordering::Relaxed);
        }
        if stay {
            t.touched = Some(now);
        }
        let msgs: Vec<Arc<str>> = t.held.iter().filter(|h| after.is_none_or(|a| h.seq > a)).map(|h| h.json.clone()).collect();
        let newest = t.held.back().map(|h| h.seq);
        let next = match (after, newest) {
            (Some(a), Some(n)) => a.max(n),
            (Some(a), None) => a,
            (None, Some(n)) => n,
            (None, None) => self.seq.load(Ordering::Relaxed),
        };
        (msgs, next, Some(t.wake.clone()))
    }

    /// May one more hold on for something to be said? If so, they're counted until `leave`.
    pub fn wait(&self, ip: IpAddr) -> bool {
        let mut w = self.waiting.lock().unwrap();
        if w.0 >= WAITING_IN_ALL || w.1.get(&ip).is_some_and(|n| *n >= WAITING_PER_CALLER) {
            return false;
        }
        w.0 += 1;
        *w.1.entry(ip).or_insert(0) += 1;
        true
    }
    pub fn leave(&self, ip: IpAddr) {
        let mut w = self.waiting.lock().unwrap();
        w.0 = w.0.saturating_sub(1);
        if let Some(n) = w.1.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                w.1.remove(&ip);
            }
        }
    }

    /// Forget what's past its time: messages, topics nobody's been at for a minute, and who's been counted.
    pub fn tidy(&self, now: Instant) {
        let idle = Duration::from_secs(60);
        let mut topics = self.topics.lock().unwrap();
        for t in topics.values_mut() {
            while t.held.front().is_some_and(|h| now.saturating_duration_since(h.born) > self.ttl) {
                t.held.pop_front();
                self.held.fetch_sub(1, Ordering::Relaxed);
            }
            t.last.retain(|_, (_, at)| now.saturating_duration_since(*at) <= idle);
        }
        topics.retain(|_, t| !t.held.is_empty() || t.touched.is_some_and(|at| now.saturating_duration_since(at) <= idle));
        drop(topics);
        self.saying.lock().unwrap().retain(|_, b| now.saturating_duration_since(b.at) <= idle);
        self.asking.lock().unwrap().retain(|_, b| now.saturating_duration_since(b.at) <= idle);
        self.keys.lock().unwrap().retain(|_, b| now.saturating_duration_since(b.at) <= idle);
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
// who's asking: behind a web server on this machine, the address it passes on (the last it added)
fn caller(peer: SocketAddr, h: &HeaderMap) -> IpAddr {
    if peer.ip().is_loopback() {
        if let Some(ip) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse().ok()) {
            return ip;
        }
    }
    peer.ip()
}
fn answer(st: &Live, status: StatusCode, body: String) -> Response {
    let mut r = (status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body).into_response();
    if st.cors {
        let h = r.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type"));
        h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    }
    r
}
fn refuse(st: &Live, no: No) -> Response {
    answer(st, no.status(), serde_json::json!({ "ok": false, "code": no.code(), "error": no.says(), "now": now_ms() }).to_string())
}

async fn about(State(st): State<Arc<Live>>) -> Response {
    answer(&st, StatusCode::OK, serde_json::json!({ "ok": true, "live": 1, "now": now_ms(), "ttl": st.ttl.as_secs(), "text": MAX_TEXT, "wait": MAX_WAIT_SECS }).to_string())
}
async fn preflight(State(st): State<Arc<Live>>) -> Response {
    answer(&st, StatusCode::NO_CONTENT, String::new())
}
async fn say(State(st): State<Arc<Live>>, Path(topic): Path<String>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    match st.say(&topic, &body, caller(peer, &headers), Instant::now(), now_ms()) {
        Ok(seq) => answer(&st, StatusCode::OK, serde_json::json!({ "ok": true, "seq": seq, "now": now_ms() }).to_string()),
        Err(no) => refuse(&st, no),
    }
}
#[derive(Deserialize)]
struct Ask {
    after: Option<u64>,
    wait: Option<u64>,
}
// (counted as waiting until this is let go of, however the wait ends: answered, timed out, or hung up on)
struct Waiting(Arc<Live>, IpAddr);
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.leave(self.1);
    }
}
async fn read(State(st): State<Arc<Live>>, Path(topic): Path<String>, Query(q): Query<Ask>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let ip = caller(peer, &headers);
    if !allow(&st.asking, ip, READ_RATE, Instant::now()) {
        return refuse(&st, No::Slow);
    }
    if !topic_ok(&topic) {
        return refuse(&st, No::Topic);
    }
    // (with too many waiting already, this one is answered at once with what there is)
    let mut wait = q.wait.unwrap_or(0).min(MAX_WAIT_SECS);
    let _counted = if wait > 0 && st.wait(ip) { Some(Waiting(st.clone(), ip)) } else { None };
    if _counted.is_none() {
        wait = 0;
    }
    let until = tokio::time::Instant::now() + Duration::from_secs(wait);
    loop {
        let (msgs, next, wake) = st.read(&topic, q.after, Instant::now(), wait > 0);
        let done = !msgs.is_empty() || tokio::time::Instant::now() >= until;
        if done || wake.is_none() {
            // (each message goes out as it was put together when it came in)
            let mut body = format!("{{\"now\":{},\"next\":{},\"ttl\":{},\"msgs\":[", now_ms(), next, st.ttl.as_secs());
            for (i, m) in msgs.iter().enumerate() {
                if i > 0 {
                    body.push(',');
                }
                body.push_str(m);
            }
            body.push_str("]}");
            return answer(&st, StatusCode::OK, body);
        }
        // nothing yet: wait to be woken by the next thing said here, or for the time to run out.
        // (Looked at once more after starting to listen, so nothing said in between is missed.)
        let wake = wake.unwrap();
        let woken = wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        if !st.read(&topic, q.after, Instant::now(), true).0.is_empty() {
            continue;
        }
        tokio::select! { _ = &mut woken => {}, _ = tokio::time::sleep_until(until) => {} }
    }
}

pub fn router(st: Arc<Live>) -> Router {
    Router::new()
        .route("/live", get(about).options(preflight))
        .route("/live/:topic", get(read).post(say).options(preflight))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(st)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let st = Arc::new(Live::new(Duration::from_secs(args.ttl.clamp(2, 120)), args.cors, now_ms()));
    let tidy = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            tidy.tidy(Instant::now());
        }
    });
    let listener = match tokio::net::TcpListener::bind(&args.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("csd-live: can't listen at {}: {e}", args.listen);
            std::process::exit(1);
        }
    };
    println!("csd-live: a live channel at http://{} (messages held {} seconds, none kept)", args.listen, st.ttl.as_secs());
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(e) = axum::serve(listener, router(st).into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(stop).await {
        eprintln!("csd-live: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    fn key(n: u8) -> (SecretKey, [u8; 33]) {
        let sk = SecretKey::from_slice(&[n; 32]).unwrap();
        (sk, PublicKey::from_secret_key(SECP256K1, &sk).serialize())
    }
    fn sign(sk: &SecretKey, digest: &[u8; 32]) -> [u8; 64] {
        SECP256K1.sign_ecdsa(&Message::from_digest_slice(digest).unwrap(), sk).serialize_compact()
    }
    fn body(topic: &str, sk: &SecretKey, pub33: &[u8; 33], at: u64, text: &str) -> Vec<u8> {
        serde_json::json!({ "at": at, "text": text, "pub": hex::encode(pub33), "sig": hex::encode(sign(sk, &said_digest(topic, at, text))) }).to_string().into_bytes()
    }
    const T0: u64 = 1_764_450_000_000;
    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    // Worked out by the kit (kit/src/live.ts), for the key whose every byte is 1: what's signed, and a
    // signature of its making. The two have to agree to the byte.
    #[test]
    fn agrees_with_the_kit() {
        let (_, p) = key(1);
        assert_eq!(hex::encode(p), "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f");
        assert_eq!(hex::encode(addr20(&p)), "79b000887626b294a914501a4cd226b58b235983");
        assert_eq!(hex::encode(said_digest("roam.here", T0, "f1,1.5,-2.25,0.5,w")), KIT_SAID);
        assert_eq!(hex::encode(grant_digest("roam.here", &key(2).1, 1_764_453_600)), KIT_GRANT);
        assert!(signed(&said_digest("roam.here", T0, "f1,1.5,-2.25,0.5,w"), &unhex::<64>(KIT_SIG).unwrap(), &p));
    }
    const KIT_SAID: &str = "ff4e887b11115b5c462e6d84515035445712d157077c44475bca13d0e18f7d23";
    const KIT_GRANT: &str = "3ac28392c8a2d70640da7d2883bc1dc102659a389bbd973c765e34ae39db5d3b";
    const KIT_SIG: &str = "2731e9ac488579b29b0a796442b00c1bf8d665e3d6c7b81b2d641044d47fdb15178219528e4ebd448fc68e42b0f4882fa06c2a157ef5b776a2f843d7659b8830";

    #[test]
    fn said_held_handed_out_and_forgotten() {
        let st = Live::new(Duration::from_secs(15), false, T0);
        let (sk, p) = key(1);
        let t = Instant::now();
        let seq = st.say("roam.here", &body("roam.here", &sk, &p, T0, "hello"), ip(1), t, T0).unwrap();
        let (msgs, next, _) = st.read("roam.here", None, t, false);
        assert_eq!((msgs.len(), next), (1, seq));
        let m: serde_json::Value = serde_json::from_str(&msgs[0]).unwrap();
        assert_eq!(m["from"], format!("0x{}", hex::encode(addr20(&p))));
        assert_eq!((m["text"].as_str(), m["at"].as_u64(), m["seq"].as_u64()), (Some("hello"), Some(T0), Some(seq)));
        // what's needed to check it oneself comes back with it
        assert!(signed(&said_digest("roam.here", T0, "hello"), &unhex::<64>(m["sig"].as_str().unwrap()).unwrap(), &unhex::<33>(m["pub"].as_str().unwrap()).unwrap()));
        // nothing newer than what's been had; nothing under another topic; and after its time, nothing at all
        assert!(st.read("roam.here", Some(next), t, false).0.is_empty());
        assert!(st.read("chess.live", None, t, false).0.is_empty());
        assert_eq!(st.read("roam.here", None, t + Duration::from_secs(14), false).0.len(), 1);
        assert!(st.read("roam.here", None, t + Duration::from_secs(16), false).0.is_empty());
        st.tidy(t + Duration::from_secs(90));
        assert!(st.topics.lock().unwrap().is_empty());
    }

    #[test]
    fn only_what_its_key_signed() {
        let st = Live::new(Duration::from_secs(15), false, T0);
        let (sk, p) = key(1);
        let (sk2, _) = key(2);
        let t = Instant::now();
        let say = |b: Vec<u8>, topic: &str| st.say(topic, &b, ip(1), t, T0);
        // signed for another topic, by another key, or changed after signing
        assert_eq!(say(body("roam.here", &sk, &p, T0, "hello"), "chess.live"), Err(No::Signature));
        assert_eq!(say(body("roam.here", &sk2, &p, T0, "hello"), "roam.here"), Err(No::Signature));
        let mut b: serde_json::Value = serde_json::from_slice(&body("roam.here", &sk, &p, T0, "hello")).unwrap();
        b["text"] = "goodbye".into();
        assert_eq!(say(b.to_string().into_bytes(), "roam.here"), Err(No::Signature));
        // the same signature with its other half (high-S): not taken, as the node wouldn't
        let d = said_digest("roam.here", T0, "hello");
        let s = sign(&sk, &d);
        let n = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41u8];
        let mut high = s;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = n[i] as i16 - s[32 + i] as i16 - borrow;
            high[32 + i] = v.rem_euclid(256) as u8;
            borrow = if v < 0 { 1 } else { 0 };
        }
        assert!(signed(&d, &s, &p) && !signed(&d, &high, &p));
        // not a message at all; too long; a control character; a topic that isn't one
        assert_eq!(say(b"{}".to_vec(), "roam.here"), Err(No::Shape));
        assert_eq!(say(body("roam.here", &sk, &p, T0, &"x".repeat(257)), "roam.here"), Err(No::Text));
        assert_eq!(say(body("roam.here", &sk, &p, T0, "a\nb"), "roam.here"), Err(No::Text));
        assert_eq!(say(body("a b", &sk, &p, T0, "hello"), "a b"), Err(No::Topic));
        assert!(st.read("roam.here", None, t, false).0.is_empty());
        assert!(say(body("roam.here", &sk, &p, T0, &"x".repeat(256)), "roam.here").is_ok());
    }

    #[test]
    fn nothing_twice_nothing_stale_nothing_in_a_flood() {
        let st = Live::new(Duration::from_secs(15), false, T0);
        let (sk, p) = key(1);
        let t = Instant::now();
        // by this door's clock, to within half a minute
        assert_eq!(st.say("a", &body("a", &sk, &p, T0 - 31_000, "x"), ip(1), t, T0), Err(No::Clock));
        assert_eq!(st.say("a", &body("a", &sk, &p, T0 + 31_000, "x"), ip(1), t, T0), Err(No::Clock));
        // said once: the same again, or anything older from the same key, isn't taken
        let one = body("a", &sk, &p, T0, "x");
        assert!(st.say("a", &one, ip(1), t, T0).is_ok());
        assert_eq!(st.say("a", &one, ip(2), t, T0), Err(No::Old));
        assert_eq!(st.say("a", &body("a", &sk, &p, T0 - 5, "y"), ip(1), t, T0), Err(No::Old));
        // (another topic is another conversation)
        assert!(st.say("b", &body("b", &sk, &p, T0, "x"), ip(1), t, T0).is_ok());
        // one key, as fast as it can: a handful at once, then a few a second
        let mut took = 1;
        for k in 1..100u64 {
            if st.say("a", &body("a", &sk, &p, T0 + k, "x"), ip(1), t, T0).is_ok() {
                took += 1;
            }
        }
        assert_eq!(took, 8);
        assert!(st.say("a", &body("a", &sk, &p, T0 + 200, "x"), ip(1), t + Duration::from_secs(1), T0 + 1000).is_ok());
        // one address on the internet with many keys: sixty at once, and no more
        let st = Live::new(Duration::from_secs(15), false, T0);
        let mut took = 0;
        for k in 0..200u8 {
            let (sk, p) = key(k.wrapping_add(3).max(1));
            if st.say("a", &body("a", &sk, &p, T0 + k as u64, "x"), ip(9), t, T0).is_ok() {
                took += 1;
            }
        }
        assert_eq!(took, 60);
        // and only so much is held for one key, however long it goes on
        let st = Live::new(Duration::from_secs(120), false, T0);
        for k in 0..100u64 {
            let _ = st.say("a", &body("a", &sk, &p, T0 + k * 1000, "x"), ip(1), t + Duration::from_secs(k), T0 + k * 1000);
        }
        assert_eq!(st.read("a", None, t + Duration::from_secs(100), false).0.len(), HELD_PER_KEY);
    }

    #[test]
    fn a_key_can_let_another_speak_for_it() {
        let st = Live::new(Duration::from_secs(15), false, T0);
        let (owner, owner_pub) = key(1);
        let (visit, visit_pub) = key(2);
        let t = Instant::now();
        let until = T0 / 1000 + 3600;
        let with = |topic: &str, grant_topic: &str, until: u64, by: &SecretKey, at: u64| {
            let mut b: serde_json::Value = serde_json::from_slice(&body(topic, &visit, &visit_pub, at, "here")).unwrap();
            b["grant"] = serde_json::json!({ "pub": hex::encode(owner_pub), "until": until, "sig": hex::encode(sign(by, &grant_digest(grant_topic, &visit_pub, until))) });
            b.to_string().into_bytes()
        };
        // granted for this topic, until an hour from now: it's from the one who granted it
        assert!(st.say("roam.here", &with("roam.here", "roam.here", until, &owner, T0), ip(1), t, T0).is_ok());
        let m: serde_json::Value = serde_json::from_str(&st.read("roam.here", None, t, false).0[0]).unwrap();
        assert_eq!(m["from"], format!("0x{}", hex::encode(addr20(&owner_pub))));
        assert_eq!(m["grant"]["until"], until);
        // a grant for another topic, one that's run out, one for longer than a week, one the owner didn't sign
        assert_eq!(st.say("chess.live", &with("chess.live", "roam.here", until, &owner, T0), ip(1), t, T0), Err(No::Grant));
        assert_eq!(st.say("roam.here", &with("roam.here", "roam.here", T0 / 1000 - 1, &owner, T0 + 1), ip(1), t, T0), Err(No::Grant));
        assert_eq!(st.say("roam.here", &with("roam.here", "roam.here", T0 / 1000 + MAX_GRANT_SECS + 60, &owner, T0 + 1), ip(1), t, T0), Err(No::Grant));
        assert_eq!(st.say("roam.here", &with("roam.here", "roam.here", until, &visit, T0 + 1), ip(1), t, T0), Err(No::Grant));
        // and with no grant, the visit's key speaks only for itself
        assert!(st.say("roam.here", &body("roam.here", &visit, &visit_pub, T0 + 2, "me"), ip(1), t, T0).is_ok());
        let all = st.read("roam.here", None, t, false).0;
        let m: serde_json::Value = serde_json::from_str(all.last().unwrap()).unwrap();
        assert_eq!(m["from"], format!("0x{}", hex::encode(addr20(&visit_pub))));
    }

    #[test]
    fn only_so_much_and_only_so_many() {
        let st = Live::new(Duration::from_secs(15), false, T0);
        let t = Instant::now();
        // waiting: a hundred from one address, and each one that leaves makes room for another
        assert!((0..WAITING_PER_CALLER).all(|_| st.wait(ip(1))));
        assert!(!st.wait(ip(1)) && st.wait(ip(2)));
        st.leave(ip(1));
        assert!(st.wait(ip(1)) && !st.wait(ip(1)));
        // what's held is counted as it comes and as it goes
        let (sk, p) = key(1);
        for k in 0..5u64 {
            st.say("a", &body("a", &sk, &p, T0 + k, "x"), ip(3), t, T0).unwrap();
        }
        assert_eq!(st.held.load(Ordering::Relaxed), 5);
        st.tidy(t + Duration::from_secs(16));
        assert_eq!(st.held.load(Ordering::Relaxed), 0);
        // a number from before this door was last started is answered as if nothing had been had
        st.say("a", &body("a", &sk, &p, T0 + 20_000, "again"), ip(3), t + Duration::from_secs(20), T0 + 20_000).unwrap();
        assert_eq!(st.read("a", Some(u64::MAX - 5), t + Duration::from_secs(20), false).0.len(), 1);
    }

    #[tokio::test]
    async fn someone_waiting_is_woken() {
        let st = Arc::new(Live::new(Duration::from_secs(15), false, T0));
        let (_, next, wake) = st.read("roam.here", None, Instant::now(), true);
        let wake = wake.unwrap();
        let woken = wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let (sk, p) = key(1);
        let st2 = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            st2.say("roam.here", &body("roam.here", &sk, &p, T0, "hello"), ip(1), Instant::now(), T0).unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), &mut woken).await.expect("woken by what was said");
        assert_eq!(st.read("roam.here", Some(next), Instant::now(), true).0.len(), 1);
    }
}
