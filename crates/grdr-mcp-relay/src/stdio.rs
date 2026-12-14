// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Decision-free bounded stdio duplex relay connecting an MCP client and child server.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use grdr_mcp_proto::McpResponse;
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::error::sanitize_diagnostic_with_limit;
use crate::hook::{
    ClientRequestOutcome, McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome,
};

#[derive(Debug)]
enum LineEvent {
    Line {
        raw_bytes: Vec<u8>,
        had_newline: bool,
    },
    Eof,
}

struct StdioCloseGuard<'a, H: McpRelayHook + ?Sized> {
    hook: &'a mut H,
    server: &'a McpServerIdentity,
    closed: bool,
}

impl<'a, H: McpRelayHook + ?Sized> StdioCloseGuard<'a, H> {
    fn new(hook: &'a mut H, server: &'a McpServerIdentity) -> Self {
        Self {
            hook,
            server,
            closed: false,
        }
    }

    async fn close(mut self) -> Result<(), McpRelayError> {
        self.closed = true;
        self.hook.on_relay_close(self.server).await
    }
}

impl<H: McpRelayHook + ?Sized> Drop for StdioCloseGuard<'_, H> {
    fn drop(&mut self) {
        if !self.closed {
            self.hook.on_relay_drop(self.server);
        }
    }
}

/// Relays newline-delimited MCP JSON-RPC frames over stdio through `hook`.
///
/// Unmodified frames are forwarded byte-for-byte as read from the wire.
pub async fn run_stdio_relay<H, R1, W1, R2, W2>(
    hook: &mut H,
    server: &McpServerIdentity,
    limits: &EndpointMcpLimits,
    client_in: R1,
    client_out: W1,
    child_in: W2,
    child_out: R2,
) -> Result<(), McpRelayError>
where
    H: McpRelayHook + ?Sized,
    R1: AsyncBufRead + Unpin,
    W1: AsyncWrite + Unpin,
    R2: AsyncBufRead + Unpin,
    W2: AsyncWrite + Unpin,
{
    let guard = StdioCloseGuard::new(hook, server);
    let relay_res = pump_stdio_duplex(
        guard.hook, server, limits, client_in, client_out, child_in, child_out,
    )
    .await;
    let close_res = guard.close().await;
    match (relay_res, close_res) {
        (Err(err), _) => Err(err),
        (Ok(()), Err(err)) => Err(err),
        (Ok(()), Ok(())) => Ok(()),
    }
}

async fn pump_stdio_duplex<H, R1, W1, R2, W2>(
    hook: &mut H,
    server: &McpServerIdentity,
    limits: &EndpointMcpLimits,
    mut client_in: R1,
    mut client_out: W1,
    child_in: W2,
    mut child_out: R2,
) -> Result<(), McpRelayError>
where
    H: McpRelayHook + ?Sized,
    R1: AsyncBufRead + Unpin,
    W1: AsyncWrite + Unpin,
    R2: AsyncBufRead + Unpin,
    W2: AsyncWrite + Unpin,
{
    let mut client_scratch = Vec::new();
    let mut child_scratch = Vec::new();
    let mut client_eof = false;
    let mut child_eof = false;
    let mut child_in_opt = Some(child_in);
    let max_bytes = limits.stdio_line_max_bytes;
    let diag_max = limits.diagnostic_max_chars;

    while !client_eof || !child_eof {
        tokio::select! {
            biased;
            res = next_bounded_line(&mut child_out, &mut child_scratch, max_bytes, diag_max), if !child_eof => {
                match res? {
                    LineEvent::Eof => child_eof = true,
                    LineEvent::Line { raw_bytes, had_newline } => {
                        handle_child_frame(
                            hook,
                            server,
                            limits,
                            &raw_bytes,
                            had_newline,
                            &mut client_out,
                            &mut child_in_opt,
                        )
                        .await?;
                    }
                }
            }
            res = next_bounded_line(&mut client_in, &mut client_scratch, max_bytes, diag_max), if !client_eof => {
                match res? {
                    LineEvent::Eof => {
                        client_eof = true;
                        if let Some(mut cin) = child_in_opt.take()
                            && let Err(err) = cin.shutdown().await
                        {
                            tracing::debug!(error = %err, "stdio child stdin shutdown failed");
                        }
                    }
                    LineEvent::Line { raw_bytes, had_newline } => {
                        handle_client_frame(
                            hook,
                            server,
                            limits,
                            &raw_bytes,
                            had_newline,
                            &mut client_out,
                            &mut child_in_opt,
                        )
                        .await?;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_client_frame<H, W1, W2>(
    hook: &mut H,
    server: &McpServerIdentity,
    limits: &EndpointMcpLimits,
    raw_bytes: &[u8],
    had_newline: bool,
    client_out: &mut W1,
    child_in_opt: &mut Option<W2>,
) -> Result<(), McpRelayError>
where
    H: McpRelayHook + ?Sized,
    W1: AsyncWrite + Unpin,
    W2: AsyncWrite + Unpin,
{
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| McpRelayError::InvalidUtf8OrFraming("non-UTF8 stdio client frame".into()))?;
    let diag_max = limits.diagnostic_max_chars;
    match hook.on_client_request(server, text, limits).await? {
        ClientRequestOutcome::Reply(resp) => write_json_line(client_out, &resp, diag_max).await,
        ClientRequestOutcome::Forward => {
            if let Some(child_in) = child_in_opt.as_mut() {
                write_raw_frame(child_in, raw_bytes, had_newline, diag_max).await?;
            }
            Ok(())
        }
    }
}

async fn handle_child_frame<H, W1, W2>(
    hook: &mut H,
    server: &McpServerIdentity,
    limits: &EndpointMcpLimits,
    raw_bytes: &[u8],
    had_newline: bool,
    client_out: &mut W1,
    child_in_opt: &mut Option<W2>,
) -> Result<(), McpRelayError>
where
    H: McpRelayHook + ?Sized,
    W1: AsyncWrite + Unpin,
    W2: AsyncWrite + Unpin,
{
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| McpRelayError::InvalidUtf8OrFraming("non-UTF8 stdio server frame".into()))?;
    let diag_max = limits.diagnostic_max_chars;
    match hook
        .on_server_response(RelayChannel::Stdio, server, text, limits)
        .await?
    {
        ServerResponseOutcome::Forward => {
            write_raw_frame(client_out, raw_bytes, had_newline, diag_max).await
        }
        ServerResponseOutcome::Replace(replaced) => {
            write_raw_frame(client_out, replaced.as_bytes(), true, diag_max).await
        }
        ServerResponseOutcome::ReplyToServer(resp) => {
            if let Some(child_in) = child_in_opt.as_mut() {
                write_json_line(child_in, &resp, diag_max).await?;
            }
            Ok(())
        }
    }
}

async fn next_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
    diag_max_chars: usize,
) -> Result<LineEvent, McpRelayError> {
    loop {
        if let Some(nl_pos) = scratch.iter().position(|&b| b == b'\n') {
            let mut bytes: Vec<u8> = scratch.drain(..nl_pos.saturating_add(1)).collect();
            let had_newline = bytes.last() == Some(&b'\n');
            if had_newline {
                bytes.pop();
            }
            return Ok(LineEvent::Line {
                raw_bytes: bytes,
                had_newline,
            });
        }
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| stdio_transport_err(&e, diag_max_chars))?;
        if available.is_empty() {
            if scratch.is_empty() {
                return Ok(LineEvent::Eof);
            }
            let bytes = std::mem::take(scratch);
            return Ok(LineEvent::Line {
                raw_bytes: bytes,
                had_newline: false,
            });
        }
        let nl_in_chunk = available.iter().position(|&b| b == b'\n');
        let consume = nl_in_chunk.map_or(available.len(), |i| i.saturating_add(1));
        if scratch.len().saturating_add(consume) > max_bytes {
            return Err(McpRelayError::FrameLimitExceeded {
                kind: "stdio_line",
                max_bytes,
            });
        }
        if let Some(slice) = available.get(..consume) {
            scratch.extend_from_slice(slice);
        }
        reader.consume(consume);
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &McpResponse,
    diag_max_chars: usize,
) -> Result<(), McpRelayError> {
    let encoded = serde_json::to_string(resp).map_err(|e| {
        McpRelayError::InvalidUtf8OrFraming(sanitize_diagnostic_with_limit(
            &e.to_string(),
            diag_max_chars,
        ))
    })?;
    write_raw_frame(writer, encoded.as_bytes(), true, diag_max_chars).await
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    with_newline: bool,
    diag_max_chars: usize,
) -> Result<(), McpRelayError> {
    writer
        .write_all(bytes)
        .await
        .map_err(|e| stdio_transport_err(&e, diag_max_chars))?;
    if with_newline {
        writer
            .write_all(b"\n")
            .await
            .map_err(|e| stdio_transport_err(&e, diag_max_chars))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| stdio_transport_err(&e, diag_max_chars))
}

fn stdio_transport_err(err: &std::io::Error, diag_max_chars: usize) -> McpRelayError {
    McpRelayError::Transport(sanitize_diagnostic_with_limit(
        &err.to_string(),
        diag_max_chars,
    ))
}
