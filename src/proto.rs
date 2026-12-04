//! Wire protocol v1.
//!
//! Every message on the control channel is a length-prefixed JSON document:
//!
//! ```text
//! +----------------+----------------------+
//! | u32 BE length  | JSON payload         |
//! +----------------+----------------------+
//! ```
//!
//! A data connection sends exactly one `Hello` frame and is then a raw byte
//! stream (still inside TLS) until either side closes.

use std::io;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound for one JSON frame. Anything bigger is a protocol error, which
/// keeps a malicious peer from making us allocate unbounded memory.
pub const MAX_FRAME: usize = 64 * 1024;

/// Messages sent by the tunnel client (the machine behind NAT).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Claim a route that the relay already listens on.
    Register { name: String },
    /// First (and only) frame on a data connection.
    Hello { conn_id: u64 },
    /// Keepalive.
    Ping { ts: u64 },
}

/// Messages sent by the relay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayMsg {
    RegisterAck {
        name: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Ask the client to open a data connection for `conn_id`.
    Open {
        name: String,
        conn_id: u64,
    },
    Pong {
        ts: u64,
    },
    Error {
        message: String,
    },
}

pub async fn read_frame<R>(r: &mut R) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {n} out of range"),
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn write_frame<W>(w: &mut W, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {} out of range", payload.len()),
        ));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

pub async fn write_json<W, T>(w: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    write_frame(w, &payload).await?;
    Ok(())
}

pub async fn read_json<R, T>(r: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let payload = read_frame(r).await?;
    Ok(serde_json::from_slice(&payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip() {
        let msg = RelayMsg::Open {
            name: "api".into(),
            conn_id: 42,
        };
        let mut buf = Vec::new();
        write_json(&mut buf, &msg).await.unwrap();
        let got: RelayMsg = read_json(&mut &buf[..]).await.unwrap();
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME as u32) + 1).to_be_bytes());
        let err = read_frame(&mut &buf[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_zero_frame() {
        let buf = 0u32.to_be_bytes();
        let err = read_frame(&mut &buf[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn json_shape_is_stable() {
        // The C++ client will hand-write these, so pin the shape in a test.
        let s = serde_json::to_string(&ClientMsg::Hello { conn_id: 7 }).unwrap();
        assert_eq!(s, r#"{"type":"hello","conn_id":7}"#);
        let s = serde_json::to_string(&RelayMsg::RegisterAck {
            name: "api".into(),
            ok: true,
            error: None,
        })
        .unwrap();
        assert_eq!(s, r#"{"type":"register_ack","name":"api","ok":true}"#);
    }
}
