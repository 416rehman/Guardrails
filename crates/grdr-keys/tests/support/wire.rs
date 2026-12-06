// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A loopback HTTP/1.1 server for the cloud KMS tests, so the shipped SDK and REST adapters
//! run end to end: request signing, serialisation, error parsing and timeouts included. Each
//! connection carries one request and is closed after the reply.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use url::Url;

pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub enum Reply {
    Json {
        status: u16,
        content_type: &'static str,
        body: Value,
    },
    /// Closes the connection without an answer, as a dropped network does.
    Drop,
    /// Answers only after this long, as a stalled service does.
    Hang(Duration),
}

pub type Handler = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

pub struct WireServer {
    pub url: Url,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

impl WireServer {
    pub fn start(handler: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let handler = handler.clone();
                std::thread::spawn(move || serve(stream, &handler));
            }
        });
        Self { url }
    }
}

fn serve(stream: TcpStream, handler: &Handler) {
    let Some(request) = read_request(&stream) else {
        return;
    };
    match handler(&request) {
        Reply::Drop => {}
        Reply::Hang(delay) => std::thread::sleep(delay),
        Reply::Json {
            status,
            content_type,
            body,
        } => {
            let body = serde_json::to_vec(&body).unwrap();
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n",
                body.len()
            );
            let mut stream = stream;
            drop(stream.write_all(head.as_bytes()));
            drop(stream.write_all(&body));
        }
    }
}

fn read_request(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }
    let len = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

/// CRC32C (Castagnoli), table driven: an oracle written apart from the back end's own.
pub fn crc32c(data: &[u8]) -> u32 {
    let table: Vec<u32> = (0..256_u32)
        .map(|mut c| {
            for _ in 0..8 {
                c = if c & 1 == 1 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
            c
        })
        .collect();
    !data.iter().fold(u32::MAX, |crc, &b| {
        table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8)
    })
}
