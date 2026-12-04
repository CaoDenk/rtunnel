//! Wire protocol v2: one mTLS connection carries control JSON and multiplexed
//! data streams.
//!
//! Every packet is:
//!
//! ```text
//! +----------------+--------+----------------------+
//! | u32 BE length  | u8 kind| body                 |
//! +----------------+--------+----------------------+
//! ```
//!
//! `length` counts the kind byte plus the body. `kind` is `0` for a JSON
//! control message and `1` for a multiplexed data frame. The 64 KiB cap is
//! checked before allocating, so a malicious peer cannot make us reserve
//! unbounded memory.
//!
//! A data body is:
//!
//! ```text
//! +----------------+--------+----------------------+
//! | u64 BE stream  | u8 flags| data                |
//! +----------------+--------+----------------------+
//! ```
//!
//! Flags are `DATA=0`, `FIN=1`, `RST=2`, `WINDOW=3`. `FIN` is a half-close,
//! not a full close; the opposite direction may keep flowing. `WINDOW` carries
//! a `u32` byte count and replenishes the peer's send credit for this stream.

use std::io;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound for one packet body (kind + payload). Anything bigger is a
/// protocol error.
pub const MAX_BODY: usize = 64 * 1024;

pub const KIND_CONTROL: u8 = 0;
pub const KIND_DATA: u8 = 1;

pub const FLAG_DATA: u8 = 0;
pub const FLAG_FIN: u8 = 1;
pub const FLAG_RST: u8 = 2;
pub const FLAG_WINDOW: u8 = 3;

/// `u64 stream_id` + `u8 flags`.
pub const DATA_HEADER: usize = 9;

/// Messages sent by the tunnel client (the machine behind NAT).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Claim a route that the relay already listens on.
    Register { name: String },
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
    /// Open a logical stream for a user connection. Data frames follow on the
    /// same control connection.
    Open {
        name: String,
        stream_id: u64,
    },
    Pong {
        ts: u64,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: u8,
    pub body: Vec<u8>,
}

pub async fn read_packet<R>(r: &mut R) -> io::Result<Packet>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("packet length {n} out of range"),
        ));
    }

    let mut kind = [0u8; 1];
    r.read_exact(&mut kind).await?;

    let mut body = vec![0u8; n - 1];
    r.read_exact(&mut body).await?;
    Ok(Packet {
        kind: kind[0],
        body,
    })
}

pub async fn write_packet<W>(w: &mut W, packet: &Packet) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let n = packet.body.len() + 1;
    if n > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("packet length {n} out of range"),
        ));
    }
    w.write_all(&(n as u32).to_be_bytes()).await?;
    w.write_all(&[packet.kind]).await?;
    w.write_all(&packet.body).await?;
    w.flush().await
}

pub fn control_packet<T: Serialize>(msg: &T) -> Result<Packet> {
    Ok(Packet {
        kind: KIND_CONTROL,
        body: serde_json::to_vec(msg)?,
    })
}

pub fn data_packet(stream_id: u64, flags: u8, data: &[u8]) -> Packet {
    let mut body = Vec::with_capacity(DATA_HEADER + data.len());
    body.extend_from_slice(&stream_id.to_be_bytes());
    body.push(flags);
    body.extend_from_slice(data);
    Packet {
        kind: KIND_DATA,
        body,
    }
}

pub fn window_packet(stream_id: u64, bytes: u32) -> Packet {
    let mut body = Vec::with_capacity(DATA_HEADER + 4);
    body.extend_from_slice(&stream_id.to_be_bytes());
    body.push(FLAG_WINDOW);
    body.extend_from_slice(&bytes.to_be_bytes());
    Packet {
        kind: KIND_DATA,
        body,
    }
}

pub fn decode_data(body: &[u8]) -> Option<(u64, u8, &[u8])> {
    if body.len() < DATA_HEADER {
        return None;
    }
    let stream_id = u64::from_be_bytes(body[..8].try_into().ok()?);
    let flags = body[8];
    Some((stream_id, flags, &body[DATA_HEADER..]))
}

pub fn decode_window(data: &[u8]) -> Option<u32> {
    if data.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes(data.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_packet_roundtrip() {
        let msg = RelayMsg::Open {
            name: "api".into(),
            stream_id: 42,
        };
        let packet = control_packet(&msg).unwrap();
        let mut buf = Vec::new();
        write_packet(&mut buf, &packet).await.unwrap();
        let got = read_packet(&mut &buf[..]).await.unwrap();
        assert_eq!(got.kind, KIND_CONTROL);
        let decoded: RelayMsg = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(decoded, msg);
    }

    #[tokio::test]
    async fn data_packet_roundtrip() {
        let packet = data_packet(7, FLAG_DATA, b"hello");
        let mut buf = Vec::new();
        write_packet(&mut buf, &packet).await.unwrap();
        let got = read_packet(&mut &buf[..]).await.unwrap();
        assert_eq!(got.kind, KIND_DATA);
        let (stream_id, flags, data) = decode_data(&got.body).unwrap();
        assert_eq!(stream_id, 7);
        assert_eq!(flags, FLAG_DATA);
        assert_eq!(data, b"hello");
    }

    #[tokio::test]
    async fn window_packet_roundtrip() {
        let packet = window_packet(7, 16 * 1024);
        let mut buf = Vec::new();
        write_packet(&mut buf, &packet).await.unwrap();
        let got = read_packet(&mut &buf[..]).await.unwrap();
        assert_eq!(got.kind, KIND_DATA);
        let (stream_id, flags, data) = decode_data(&got.body).unwrap();
        assert_eq!(stream_id, 7);
        assert_eq!(flags, FLAG_WINDOW);
        assert_eq!(decode_window(data), Some(16 * 1024));
    }

    #[test]
    fn window_rejects_wrong_length() {
        assert!(decode_window(&[0u8; 3]).is_none());
        assert!(decode_window(&[0u8; 5]).is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_packet() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_BODY as u32) + 1).to_be_bytes());
        let err = read_packet(&mut &buf[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_zero_packet() {
        let buf = 0u32.to_be_bytes();
        let err = read_packet(&mut &buf[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_short_data_header() {
        assert!(decode_data(&[0u8; DATA_HEADER - 1]).is_none());
    }

    #[test]
    fn json_shape_is_stable() {
        // A hand-written client needs these exact field names.
        let s = serde_json::to_string(&ClientMsg::Register { name: "api".into() }).unwrap();
        assert_eq!(s, r#"{"type":"register","name":"api"}"#);
        let s = serde_json::to_string(&RelayMsg::Open {
            name: "api".into(),
            stream_id: 7,
        })
        .unwrap();
        assert_eq!(s, r#"{"type":"open","name":"api","stream_id":7}"#);
        let s = serde_json::to_string(&RelayMsg::RegisterAck {
            name: "api".into(),
            ok: true,
            error: None,
        })
        .unwrap();
        assert_eq!(s, r#"{"type":"register_ack","name":"api","ok":true}"#);
    }
}
