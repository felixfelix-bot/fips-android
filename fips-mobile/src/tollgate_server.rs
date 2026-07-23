//! TollGate HTTP-01 server.
//!
//! Minimal HTTP server on `:2121` implementing the TollGate protocol.
//! Uses a raw `tokio::net::TcpListener` — no axum/hyper — to keep the
//! dependency tree small.
//!
//! ## Endpoints
//!
//! | Method | Path       | Description                                         |
//! |--------|------------|-----------------------------------------------------|
//! | GET    | `/`        | Advertisement JSON (NIP-kind 10021): pricing, mint   |
//! | POST   | `/`        | Accept raw cashu token, verify, return session (1022)|
//! | GET    | `/whoami`  | Return client's source IP as device identifier      |
//! | GET    | `/usage`   | Return remaining quota for the requesting client     |

use std::net::Ipv6Addr;
use std::sync::Arc;

use log::{error, info, warn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::payment::PaymentGate;

/// Default bind address — `0.0.0.0` so it is reachable from the FIPS overlay.
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:2121";

/// Maximum request size (headers + body).  Cashu tokens are typically < 4 KB
/// but multi-proof tokens can be larger.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Spawn the TollGate HTTP server on the current tokio runtime.
///
/// Returns immediately; the server runs until the runtime is shut down or
/// the listener errors fatally.
pub async fn spawn(gate: Arc<PaymentGate>) {
    spawn_on(gate, DEFAULT_BIND_ADDR).await;
}

/// Same as [`spawn`] but with a configurable bind address (useful for tests).
pub async fn spawn_on(gate: Arc<PaymentGate>, bind_addr: &str) {
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!("TollGate: failed to bind {bind_addr}: {e}");
            return;
        }
    };
    info!("TollGate HTTP server listening on {bind_addr}");

    // Background reaper — prune expired sessions every 60 s.
    {
        let gate = gate.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                gate.reap_expired();
            }
        });
    }

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let gate = gate.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, peer, gate).await {
                        warn!("TollGate connection from {peer}: {e}");
                    }
                });
            }
            Err(e) => {
                error!("TollGate accept error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-connection handler
// ---------------------------------------------------------------------------

/// Handle a single HTTP/1.1 connection: read request → dispatch → respond.
async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    gate: Arc<PaymentGate>,
) -> std::io::Result<()> {
    let peer_v6 = peer_to_ipv6(&peer);

    // Read until we find the header/body boundary or hit the limit.
    let mut buf = vec![0u8; MAX_REQUEST_BYTES];
    let mut total = 0;
    let mut header_end = None;

    loop {
        if total >= buf.len() {
            // Request too large.
            return write_response(&mut stream, 413, "text/plain", "request too large").await;
        }
        let n = stream.read(&mut buf[total..]).await?;
        if n == 0 {
            return Ok(()); // client closed
        }
        total += n;

        // Search for \r\n\r\n (standard) or \n\n (lenient).
        let window = &buf[..total];
        if let Some(idx) = find_subsequence(window, b"\r\n\r\n") {
            header_end = Some(idx + 4);
            break;
        }
        if let Some(idx) = find_subsequence(window, b"\n\n") {
            header_end = Some(idx + 2);
            break;
        }
    }

    let header_end = header_end.unwrap_or(total);

    // Clone parsed header data so buf is no longer immutably borrowed
    // when we read the POST body into the same buffer below.
    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();

    // Parse request line.
    let request_line = header_str.lines().next().unwrap_or("");
    let mut rl_parts = request_line.split_whitespace();
    let method = rl_parts.next().unwrap_or("").to_string();
    let path = rl_parts.next().unwrap_or("/").to_string();

    // Parse Content-Length for POST bodies.
    let content_length = parse_content_length(&header_str);

    // Collect the body: whatever is already in the buffer after headers,
    // plus any remaining bytes we still need to read.
    let body = if let Some(cl) = content_length {
        let cl = cl.min(MAX_REQUEST_BYTES);
        let mut body = Vec::with_capacity(cl);
        let already = (total - header_end).min(cl);
        body.extend_from_slice(&buf[header_end..header_end + already]);
        while body.len() < cl {
            let to_read = (cl - body.len()).min(buf.len());
            let n = stream.read(&mut buf[..to_read]).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&body).to_string()
    } else {
        String::from_utf8_lossy(&buf[header_end..total]).to_string()
    };

    // Dispatch.
    let (status, content_type, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", "/") => advertisement(&gate),
        ("GET", "/whoami") => {
            let json = serde_json::json!({
                "ip": peer.to_string(),
                "fips_address": peer_v6.to_string(),
            });
            ok_json(json)
        }
        ("GET", "/usage") => {
            if let Some((bytes, secs)) = gate.session_info(&peer_v6) {
                ok_json(serde_json::json!({
                    "bytes_remaining": bytes,
                    "seconds_remaining": secs,
                }))
            } else {
                notice_json(200, "no active session")
            }
        }
        ("POST", "/") => {
            let token = body.trim();
            if token.is_empty() {
                notice_json(400, "empty token body")
            } else {
                match gate.process_payment(token, peer_v6).await {
                    Ok(session) => ok_json(serde_json::json!({
                        "kind": 1022,
                        "paid_until_secs": session.remaining_seconds(),
                        "bytes_remaining": session.remaining_bytes(),
                    })),
                    Err(e) => notice_json(402, &e.to_string()),
                }
            }
        }
        _ => (404, "text/plain", "not found".into()),
    };

    write_response(&mut stream, status, content_type, &resp_body).await
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

/// TollGate advertisement (NIP-kind 10021).
fn advertisement(gate: &PaymentGate) -> (u16, &'static str, String) {
    ok_json(serde_json::json!({
        "kind": 10021,
        "tags": [
            ["metric", "bytes"],
            ["step_size", "1048576"],
            [
                "price_per_step",
                "cashu",
                gate.price_per_mb().to_string(),
                "msat",
                gate.mint_url(),
                1u64,
            ],
        ],
    }))
}

fn ok_json(value: serde_json::Value) -> (u16, &'static str, String) {
    (200, "application/json", value.to_string())
}

/// TollGate notice (NIP-kind 21023).
fn notice_json(status: u16, reason: &str) -> (u16, &'static str, String) {
    let body = serde_json::json!({
        "kind": 21023,
        "content": reason,
    });
    (status, "application/json", body.to_string())
}

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        402 => "Payment Required",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {status} {status_text}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        len = body.len(),
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP parsing helpers
// ---------------------------------------------------------------------------

/// Find the first occurrence of `needle` in `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// Extract `Content-Length` value from HTTP headers.
fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("content-length") {
                return val.trim().parse().ok();
            }
        }
    }
    None
}

/// Map any `SocketAddr` to an `Ipv6Addr` (IPv4 → IPv4-mapped-IPv6).
fn peer_to_ipv6(peer: &std::net::SocketAddr) -> Ipv6Addr {
    match peer {
        std::net::SocketAddr::V6(v6) => *v6.ip(),
        std::net::SocketAddr::V4(v4) => v4.ip().to_ipv6_mapped(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_header_boundary() {
        assert_eq!(find_subsequence(b"a\r\n\r\nb", b"\r\n\r\n"), Some(1));
        assert_eq!(find_subsequence(b"hello\n\nworld", b"\n\n"), Some(5));
        assert_eq!(find_subsequence(b"no boundary", b"\r\n\r\n"), None);
    }

    #[test]
    fn parses_content_length() {
        let h = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(parse_content_length(h), Some(42));
        let h2 = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(parse_content_length(h2), None);
    }

    #[test]
    fn ipv4_maps_to_ipv6() {
        let addr: std::net::SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let v6 = peer_to_ipv6(&addr);
        assert!(v6.to_string().contains("10.0.0.1"));
    }

    #[test]
    fn advertisement_has_correct_kind() {
        let gate = PaymentGate::new("https://mint.example.cash".into(), 1, 100);
        let (status, ct, body) = advertisement(&gate);
        assert_eq!(status, 200);
        assert_eq!(ct, "application/json");
        assert!(body.contains("\"kind\":10021"));
        assert!(body.contains("mint.example.cash"));
    }
}
