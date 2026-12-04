//! Per-stream credit windows.
//!
//! Each direction of a stream starts with [`INITIAL_WINDOW`] bytes of credit.
//! A sender must acquire credit before writing a `DATA` frame; the receiver
//! returns the same number of bytes with a `WINDOW` frame after it has written
//! those bytes to its socket. A slow consumer therefore backpressures only its
//! own stream instead of stalling every stream on the control connection.

use tokio::sync::Semaphore;

/// Initial credit for each direction of a stream. Must match the value in
/// `docs/protocol.md`.
pub(crate) const INITIAL_WINDOW: usize = 256 * 1024;

pub(crate) struct SendWindow {
    permits: Semaphore,
}

impl SendWindow {
    pub(crate) fn new() -> Self {
        Self {
            permits: Semaphore::new(INITIAL_WINDOW),
        }
    }

    /// Wait until `n` bytes of credit are available, then consume them.
    pub(crate) async fn acquire(&self, n: usize) {
        if n == 0 {
            return;
        }
        debug_assert!(n <= INITIAL_WINDOW);
        let permit = self
            .permits
            .acquire_many(n as u32)
            .await
            .expect("send window semaphore is never closed");
        // Consume the credit instead of returning it when the permit drops.
        permit.forget();
    }

    /// Return up to `n` bytes of credit, never exceeding the initial window.
    pub(crate) fn add(&self, n: usize) {
        if n == 0 {
            return;
        }
        let available = self.permits.available_permits();
        let add = n.min(INITIAL_WINDOW.saturating_sub(available));
        if add > 0 {
            self.permits.add_permits(add);
        }
    }
}
