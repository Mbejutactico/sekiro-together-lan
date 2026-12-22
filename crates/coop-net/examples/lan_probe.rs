//! Diagnostic for `lan_discovery`: does the search work between two PCs? No game needed.
//!
//!     lan_probe host <password> [seconds]   waits for a joiner, like a UDP host
//!     lan_probe join <password> [seconds]   looks for the host and joins it
//!
//! Uses the same code and ports as the mod (UDP 28101 to search, 28100 to join), so close the
//! game first. Ends with code 0 once connected.

use std::time::{Duration, Instant};

use coop_net::lan::{Beacon, HostInfo, LAN_PORT, Search, local_subnets};
use coop_net::{Role, Session, State};

const PORT: u16 = 28100;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, password) = match &args[..] {
        [m, p, ..] if m == "host" || m == "join" => (m.as_str(), p.as_str()),
        _ => {
            eprintln!("usage: lan_probe host|join <password> [seconds]");
            std::process::exit(2);
        }
    };
    let limit = Duration::from_secs(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60));
    let nets = local_subnets();
    println!("networks of this PC: {}", if nets.is_empty() { "none" } else { "" });
    for n in &nets {
        println!("  {} mask {} broadcast {}", n.ip, n.mask, n.broadcast());
    }
    let start = Instant::now();
    let connected = if mode == "host" { host(password, start, limit) } else { join(password, start, limit) };
    if !connected {
        println!("nothing in {} s: same password? UDP {PORT} and {LAN_PORT} allowed in both firewalls?", limit.as_secs());
        std::process::exit(1);
    }
}

fn frame() {
    std::thread::sleep(Duration::from_millis(16));
}

fn host(password: &str, start: Instant, limit: Duration) -> bool {
    let mut session = Session::new(([0, 0, 0, 0], PORT).into(), Role::Host, password, "probe-host").expect("UDP port in use");
    let beacon = Beacon::new(password).expect("UDP search port in use");
    println!("hosting on UDP {PORT}, answering on UDP {LAN_PORT}");
    let mut told = Vec::new();
    let mut since = None;
    while start.elapsed() < limit {
        for ip in beacon.poll(&HostInfo { port: PORT, players: 1, max_players: 2, name: "probe-host" }) {
            if !told.contains(&ip) {
                println!("told {ip} where we are");
                told.push(ip);
            }
        }
        for e in session.poll(Instant::now()) {
            println!("session: {e:?}");
        }
        if session.state() == State::Connected {
            // Stay a moment, so the joiner sees the link too.
            if since.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(2) {
                return true;
            }
        } else if since.is_some() {
            return true;
        }
        frame();
    }
    false
}

fn join(password: &str, start: Instant, limit: Duration) -> bool {
    let mut search = Search::new(password);
    println!("searching on UDP {LAN_PORT}");
    let mut session: Option<Session> = None;
    while start.elapsed() < limit {
        match &mut session {
            None => {
                if let Some(f) = search.poll(Instant::now()) {
                    println!("found {f:?} after {} ms", start.elapsed().as_millis());
                    let role = Role::Client { host: f.addr };
                    session = Some(Session::new(([0, 0, 0, 0], 0).into(), role, password, "probe-joiner").expect("UDP socket"));
                }
            }
            Some(s) => {
                for e in s.poll(Instant::now()) {
                    println!("session: {e:?}");
                }
                if s.state() == State::Connected {
                    println!("connected after {} ms", start.elapsed().as_millis());
                    return true;
                }
            }
        }
        frame();
    }
    if search.other_version() {
        println!("a host with this password answered, but it runs another version");
    }
    false
}
