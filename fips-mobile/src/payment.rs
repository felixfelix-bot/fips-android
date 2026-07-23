//! Payment-gate state tracking for the TollGate relay.
//!
//! Per-peer session tracking: paid/unpaid, byte/time quota. Thread-safe:
//! shared between the TUN reader (blocking OS thread) and the TollGate HTTP
//! server (tokio task). Uses `std::sync::Mutex` so the TUN reader's
//! [`PaymentGate::check_and_record`] can be called without async.
//!
//! CDK token verification is adapted from `tollgate-android/wallet.rs` — the
//! `receive_token()` flow that decodes and verifies a `cashuA` token against
//! the configured mint, then spends it (swap) so it can't be double-spent.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::{debug, info};

// ---------------------------------------------------------------------------
// PeerSession
// ---------------------------------------------------------------------------

/// Per-peer payment state.
#[derive(Debug, Clone)]
pub struct PeerSession {
    /// Monotonic instant at which the session expires.
    pub paid_until: Instant,
    /// Byte quota granted by the payment (`u64::MAX` = unlimited).
    pub bytes_remaining: u64,
    /// Total bytes consumed by this peer so far.
    pub bytes_used: u64,
    /// When the session was first created.
    pub started_at: Instant,
}

impl PeerSession {
    /// Build a fresh session from a payment amount (in **millisatoshi**)
    /// given a per-second and per-MB price (also in msat).
    fn from_payment(amount_msat: u64, price_per_second: u64, price_per_mb: u64) -> Self {
        let now = Instant::now();

        // Seconds of access bought.  If pricing is 0, default to 1 hour.
        let seconds = if price_per_second > 0 {
            (amount_msat / price_per_second).max(1)
        } else {
            3600
        };

        // Bytes bought (price is per MB = 1_048_576 bytes).
        // If byte pricing is 0, grant unlimited bytes for the time window.
        let bytes = if price_per_mb > 0 {
            (amount_msat / price_per_mb) * 1_048_576
        } else {
            u64::MAX
        };

        Self {
            paid_until: now + Duration::from_secs(seconds),
            bytes_remaining: bytes,
            bytes_used: 0,
            started_at: now,
        }
    }

    /// Whether this session is currently valid (not expired, bytes remaining).
    fn is_valid(&self) -> bool {
        Instant::now() < self.paid_until && self.bytes_remaining > 0
    }

    /// Remaining seconds of access (clamped at 0).
    pub fn remaining_seconds(&self) -> u64 {
        self.paid_until
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    /// Remaining bytes of access (`u64::MAX` if unlimited).
    pub fn remaining_bytes(&self) -> u64 {
        self.bytes_remaining
    }
}

// ---------------------------------------------------------------------------
// Serializable view (for UniFFI / HTTP /usage)
// ---------------------------------------------------------------------------

/// JSON-serialisable snapshot of one peer session.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerSessionRecord {
    pub peer: String,
    pub remaining_bytes: u64,
    pub remaining_seconds: u64,
    pub bytes_used: u64,
}

// ---------------------------------------------------------------------------
// PaymentGate
// ---------------------------------------------------------------------------

/// Errors returned by [`PaymentGate::process_payment`].
#[derive(Debug, thiserror::Error)]
pub enum PaymentError {
    #[error("invalid cashu token: {0}")]
    InvalidToken(String),
    #[error("mint error: {0}")]
    Mint(String),
    #[error("zero-value token")]
    ZeroValue,
}

/// Central payment tracker — thread-safe.
///
/// Shared between:
/// - the TUN reader OS thread (calls [`check_and_record`])
/// - the TollGate HTTP server tokio task (calls [`process_payment`])
///
/// Uses `std::sync::Mutex` (not tokio) so the TUN reader can lock from a
/// blocking context.
pub struct PaymentGate {
    sessions: Mutex<HashMap<Ipv6Addr, PeerSession>>,
    mint_url: Mutex<String>,
    price_per_second: AtomicU64,
    price_per_mb: AtomicU64,
}

impl PaymentGate {
    /// Create a new payment gate with the given mint URL and pricing.
    pub fn new(mint_url: String, price_per_second: u64, price_per_mb: u64) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            mint_url: Mutex::new(mint_url),
            price_per_second: AtomicU64::new(price_per_second),
            price_per_mb: AtomicU64::new(price_per_mb),
        }
    }

    // -- configuration accessors ------------------------------------------------

    pub fn mint_url(&self) -> String {
        self.mint_url.lock().unwrap().clone()
    }

    pub fn price_per_second(&self) -> u64 {
        self.price_per_second.load(Ordering::Relaxed)
    }

    pub fn price_per_mb(&self) -> u64 {
        self.price_per_mb.load(Ordering::Relaxed)
    }

    /// Update pricing at runtime. Does not retroactively change existing
    /// sessions — only affects future payments.
    pub fn set_pricing(&self, per_second: u64, per_mb: u64) {
        self.price_per_second.store(per_second, Ordering::Relaxed);
        self.price_per_mb.store(per_mb, Ordering::Relaxed);
        info!("pricing updated: {per_second} msat/s, {per_mb} msat/MB");
    }

    // -- session management -----------------------------------------------------

    /// Verify a cashu token via the configured mint and grant a session
    /// to `peer_addr`.
    ///
    /// Async because CDK wallet operations hit the mint over HTTP. Call from
    /// a tokio context (the TollGate HTTP server task).
    pub async fn process_payment(
        &self,
        token_str: &str,
        peer_addr: Ipv6Addr,
    ) -> Result<PeerSession, PaymentError> {
        let mint_url = self.mint_url();
        let pps = self.price_per_second();
        let ppmb = self.price_per_mb();

        // CDK returns the face value in **satoshi**.  Convert to msat.
        let amount_sat = receive_token_value(&mint_url, token_str).await?;
        if amount_sat == 0 {
            return Err(PaymentError::ZeroValue);
        }
        let amount_msat = amount_sat.saturating_mul(1000);

        let session = PeerSession::from_payment(amount_msat, pps, ppmb);
        info!(
            "payment accepted from {}: {} msat → {}s / {} bytes",
            peer_addr,
            amount_msat,
            session.remaining_seconds(),
            session.remaining_bytes(),
        );
        self.sessions
            .lock()
            .unwrap()
            .insert(peer_addr, session.clone());
        Ok(session)
    }

    /// Manually grant a session to a peer (admin/test override).
    pub fn grant_session(&self, peer_addr: Ipv6Addr, session: PeerSession) {
        self.sessions.lock().unwrap().insert(peer_addr, session);
    }

    /// Check whether `src_addr` is allowed to send traffic, and if so
    /// decrement its byte quota by `packet_len`.
    ///
    /// Returns `true` if the packet should be forwarded, `false` if it should
    /// be dropped. Safe to call from a blocking OS thread.
    pub fn check_and_record(&self, src_addr: &Ipv6Addr, packet_len: u64) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.get_mut(src_addr) else {
            debug!("DROP {src_addr}: no session");
            return false;
        };
        if !session.is_valid() {
            debug!(
                "DROP {src_addr}: expired ({}s, {} bytes left)",
                session.remaining_seconds(),
                session.remaining_bytes(),
            );
            return false;
        }
        session.bytes_used = session.bytes_used.saturating_add(packet_len);
        if session.bytes_remaining != u64::MAX {
            session.bytes_remaining = session.bytes_remaining.saturating_sub(packet_len);
        }
        true
    }

    /// Query remaining quota for a peer (for `/usage` endpoint).
    pub fn session_info(&self, src_addr: &Ipv6Addr) -> Option<(u64, u64)> {
        self.sessions
            .lock()
            .unwrap()
            .get(src_addr)
            .map(|s| (s.remaining_bytes(), s.remaining_seconds()))
    }

    /// Remove expired sessions. Cheap; call periodically from the HTTP task.
    pub fn reap_expired(&self) -> usize {
        let mut sessions = self.sessions.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|_, s| s.is_valid());
        let reaped = before - sessions.len();
        if reaped > 0 {
            info!("reaped {reaped} expired payment sessions");
        }
        reaped
    }

    /// Number of active sessions (includes expired-but-not-yet-reaped).
    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Snapshot of all sessions as serialisable records.
    pub fn snapshot(&self) -> Vec<PeerSessionRecord> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(addr, s)| PeerSessionRecord {
                peer: addr.to_string(),
                remaining_bytes: s.remaining_bytes(),
                remaining_seconds: s.remaining_seconds(),
                bytes_used: s.bytes_used,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// CDK token verification
// ---------------------------------------------------------------------------

/// Receive a `cashuA` token into a throwaway in-memory wallet and return
/// the face value in **satoshi**.
///
/// The wallet is discarded immediately — we only care about verifying the
/// token's validity against the mint and reading its face value. CDK's
/// `receive()` internally swaps the proofs so they can't be double-spent.
///
/// Adapted from `tollgate-android/wallet.rs::receive_token()`.
async fn receive_token_value(mint_url: &str, token_str: &str) -> Result<u64, PaymentError> {
    use std::str::FromStr;

    use cdk::mint_url::MintUrl;
    use cdk::nuts::CurrencyUnit;
    use cdk::wallet::{ReceiveOptions, WalletBuilder};
    use cdk_sqlite::wallet::memory;

    let mint = MintUrl::from_str(mint_url)
        .map_err(|e| PaymentError::InvalidToken(format!("bad mint url: {e}")))?;

    let localstore = memory::empty()
        .await
        .map_err(|e| PaymentError::Mint(format!("localstore: {e}")))?;

    // Random seed — required so each receive produces unique blinded messages.
    // Uses getrandom crate (works on Android without /dev/urandom access).
    let seed: [u8; 64] = {
        let mut s = [0u8; 64];
        getrandom::fill(&mut s).map_err(|e| PaymentError::Mint(format!("rng: {e}")))?;
        s
    };

    let wallet = WalletBuilder::new()
        .mint_url(mint)
        .unit(CurrencyUnit::Sat)
        .localstore(Arc::new(localstore))
        .seed(seed)
        .build()
        .map_err(|e| PaymentError::Mint(format!("wallet build: {e}")))?;

    let amount = wallet
        .receive(token_str, ReceiveOptions::default())
        .await
        .map_err(|e| PaymentError::InvalidToken(format!("receive: {e}")))?;

    Ok(u64::from(amount))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session(seconds: u64, bytes: u64) -> PeerSession {
        let now = Instant::now();
        PeerSession {
            paid_until: now + Duration::from_secs(seconds),
            bytes_remaining: bytes,
            bytes_used: 0,
            started_at: now,
        }
    }

    fn expired_session() -> PeerSession {
        let past = Instant::now() - Duration::from_secs(10);
        PeerSession {
            paid_until: past,
            bytes_remaining: 1_000_000,
            bytes_used: 0,
            started_at: past - Duration::from_secs(3600),
        }
    }

    #[test]
    fn unpaid_peer_is_dropped() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        assert!(!gate.check_and_record(&addr, 100));
    }

    #[test]
    fn paid_peer_is_allowed() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        gate.grant_session(addr, test_session(3600, 1_000_000));
        assert!(gate.check_and_record(&addr, 100));
    }

    #[test]
    fn expired_session_is_dropped() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        gate.grant_session(addr, expired_session());
        assert!(!gate.check_and_record(&addr, 100));
    }

    #[test]
    fn byte_quota_decrements() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        gate.grant_session(addr, test_session(3600, 500));
        // First packet: 200 bytes → allowed, 300 left.
        assert!(gate.check_and_record(&addr, 200));
        // Second packet: 400 bytes → exceeds remaining → dropped.
        assert!(!gate.check_and_record(&addr, 400));
        let (bytes, _secs) = gate.session_info(&addr).unwrap();
        assert_eq!(bytes, 300);
    }

    #[test]
    fn reap_removes_expired_only() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let a: Ipv6Addr = "fd00::1".parse().unwrap();
        let b: Ipv6Addr = "fd00::2".parse().unwrap();
        gate.grant_session(a, test_session(3600, 1_000_000));
        gate.grant_session(b, expired_session());
        assert_eq!(gate.active_count(), 2);
        assert_eq!(gate.reap_expired(), 1);
        assert_eq!(gate.active_count(), 1);
    }

    #[test]
    fn from_payment_calculates_quota() {
        // 10_000 msat, 1 msat/s → 10 000 s; 100 msat/MB → 100 MB
        let s = PeerSession::from_payment(10_000, 1, 100);
        assert_eq!(s.remaining_seconds(), 10_000);
        assert_eq!(s.remaining_bytes(), 100 * 1_048_576);
    }

    #[test]
    fn from_payment_free_tier_when_pricing_zero() {
        let s = PeerSession::from_payment(10_000, 0, 0);
        assert_eq!(s.remaining_seconds(), 3600);
        assert_eq!(s.remaining_bytes(), u64::MAX);
    }

    #[test]
    fn set_pricing_updates_atoms() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        gate.set_pricing(5, 50);
        assert_eq!(gate.price_per_second(), 5);
        assert_eq!(gate.price_per_mb(), 50);
    }

    #[test]
    fn snapshot_serialises() {
        let gate = PaymentGate::new("https://example.com".into(), 1, 1);
        let addr: Ipv6Addr = "fd00::1".parse().unwrap();
        gate.grant_session(addr, test_session(60, 1_000));
        let snap = gate.snapshot();
        assert_eq!(snap.len(), 1);
        let json = serde_json::to_string(&snap[0]).unwrap();
        assert!(json.contains("fd00::1"));
    }
}
