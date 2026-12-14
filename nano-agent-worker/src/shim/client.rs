// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-cred Unix-domain-socket client used by `nano-shim`.
//!
//! Holds ZERO API tokens, ZERO DB credentials, and opens ZERO TCP/IP sockets —
//! communicates exclusively over `NANO_SHIM_SOCK`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::adapters::stream::{next_bounded_line, BoundedLine};
use crate::shim::{
    ShimRequest, ShimResponse, MAX_SHIM_FRAME_BYTES, SHIM_SOCKET_ENV, SHIM_SOCK_ENV,
};

#[derive(Debug, Clone)]
pub struct ShimClient {
    socket_path: PathBuf,
}

impl ShimClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn from_env() -> Result<Self> {
        let raw = std::env::var(SHIM_SOCK_ENV)
            .or_else(|_| std::env::var(SHIM_SOCKET_ENV))
            .with_context(|| {
                format!(
                    "{SHIM_SOCK_ENV} / {SHIM_SOCKET_ENV} is not set; nano-shim must run inside a supervised sweep"
                )
            })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("{SHIM_SOCK_ENV} is empty");
        }
        Ok(Self::new(PathBuf::from(trimmed)))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send one request over the Unix domain socket and return its parsed response.
    pub async fn call(&self, req: &ShimRequest) -> Result<Value> {
        let stream = UnixStream::connect(&self.socket_path).await.with_context(|| {
            format!(
                "connect to supervisor UDS at {}",
                self.socket_path.display()
            )
        })?;

        let (read_half, mut write_half) = stream.into_split();
        let mut payload = serde_json::to_vec(req)?;
        payload.push(b'\n');
        write_half.write_all(&payload).await?;
        write_half.flush().await?;
        write_half.shutdown().await?;

        let mut reader = BufReader::new(read_half);
        match next_bounded_line(&mut reader, MAX_SHIM_FRAME_BYTES).await? {
            BoundedLine::Line(bytes) => {
                let resp: ShimResponse = serde_json::from_slice(&bytes)
                    .context("decode supervisor UDS response JSON")?;
                match resp {
                    ShimResponse::Ok { data } => Ok(data),
                    ShimResponse::Error {
                        message,
                        code: Some(code),
                    } => anyhow::bail!("{code}: {message}"),
                    ShimResponse::Error {
                        message,
                        code: None,
                    } => anyhow::bail!("{message}"),
                }
            }
            BoundedLine::TooLong => {
                anyhow::bail!("supervisor UDS response exceeded maximum frame size")
            }
            BoundedLine::Eof => anyhow::bail!("supervisor UDS closed connection without response"),
        }
    }
}
