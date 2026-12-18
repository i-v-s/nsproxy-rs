/// HTTP CONNECT proxy connector.
///
/// Protocol:
///   Client → Proxy:  `CONNECT host:port HTTP/1.1\r\nHost: host:port\r\n[Proxy-Authorization: Basic <b64>]\r\n\r\n`
///   Proxy  → Client: `HTTP/1.x 200 …\r\n…\r\n\r\n`
///
/// After the proxy returns 200 the TCP connection is a raw tunnel to the
/// target.  No extra dependencies — base64 encoding is inlined.
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{ProxyConnector, ProxyStream, ProxyTarget};

// ── Connector ─────────────────────────────────────────────────────────────────

/// HTTP CONNECT connector.
pub struct HttpConnector {
    server: String,
    auth: Option<(String, String)>,
}

impl HttpConnector {
    /// Create a new HTTP CONNECT connector.
    ///
    /// `auth` is an optional `(username, password)` pair used for
    /// `Proxy-Authorization: Basic` authentication.
    pub fn new(server: String, auth: Option<(String, String)>) -> Self {
        Self { server, auth }
    }
}

#[async_trait]
impl ProxyConnector for HttpConnector {
    async fn connect(&self, target: &ProxyTarget) -> Result<ProxyStream> {
        let stream = TcpStream::connect(self.server.as_str())
            .await
            .with_context(|| format!("TCP connect to HTTP proxy {}", self.server))?;

        do_connect(stream, target, self.auth.as_ref()).await
    }
}

// ── Implementation ────────────────────────────────────────────────────────────

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_HEADER_LINES: usize = 100;

fn validate_connect_target(target: &ProxyTarget) -> Result<()> {
    if let ProxyTarget::Domain { host, .. } = target {
        if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("HTTP CONNECT: invalid target host {:?}", host);
        }
    }
    Ok(())
}

async fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
    eof_context: &str,
) -> Result<(String, usize)> {
    let mut line = String::new();
    let read_bytes = (&mut *reader)
        .take((max_bytes + 1) as u64)
        .read_line(&mut line)
        .await
        .with_context(|| format!("HTTP CONNECT: {eof_context}"))?;
    if read_bytes == 0 {
        bail!("HTTP CONNECT: unexpected EOF ({eof_context})");
    }
    if read_bytes > max_bytes {
        bail!("HTTP CONNECT: response headers exceeded size limit");
    }
    if !line.ends_with('\n') {
        bail!("HTTP CONNECT: unexpected EOF before newline ({eof_context})");
    }
    Ok((line, read_bytes))
}

async fn do_connect(
    stream: TcpStream,
    target: &ProxyTarget,
    auth: Option<&(String, String)>,
) -> Result<ProxyStream> {
    validate_connect_target(target)?;
    let target_str = target.to_string();

    // ── Build request ─────────────────────────────────────────────────────────
    let mut request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n",
        target = target_str,
    );

    if let Some((user, pass)) = auth {
        let credentials = base64_encode(format!("{}:{}", user, pass).as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", credentials));
    }

    request.push_str("\r\n");

    // Wrap in a BufReader for line-oriented response reading.
    // Preserve any tunnel bytes prefetched while reading the response headers.
    let mut buf_stream = BufReader::new(stream);

    buf_stream
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .context("HTTP CONNECT: write request")?;

    // ── Read status line ──────────────────────────────────────────────────────
    // e.g. "HTTP/1.1 200 Connection established\r\n"
    let (status_line, mut total_header_bytes) =
        read_bounded_line(&mut buf_stream, MAX_RESPONSE_HEADER_BYTES, "read status line").await?;

    let status_line = status_line.trim_end_matches(['\r', '\n']);

    tracing::debug!("HTTP CONNECT: status line: {:?}", status_line);

    // Parse status code from "HTTP/x.y NNN …"
    let status_code = parse_status_code(status_line)?;

    if status_code != 200 {
        bail!(
            "HTTP CONNECT to {} failed with status {}",
            target_str,
            status_code
        );
    }

    // ── Drain remaining response headers ─────────────────────────────────────
    // Headers end at the first blank line.
    let mut header_lines = 0usize;
    loop {
        let remaining = MAX_RESPONSE_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining == 0 {
            bail!("HTTP CONNECT: response headers exceeded size limit");
        }
        let (line, read_bytes) =
            read_bounded_line(&mut buf_stream, remaining, "read header line").await?;
        total_header_bytes += read_bytes;
        header_lines += 1;
        if header_lines > MAX_RESPONSE_HEADER_LINES {
            bail!("HTTP CONNECT: response headers exceeded size limit");
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        tracing::trace!("HTTP CONNECT: skipping header: {:?}", trimmed);
    }

    tracing::debug!("HTTP CONNECT: tunnel established to {}", target_str);

    let buffered = buf_stream.buffer().to_vec();
    Ok(ProxyStream::new(buf_stream.into_inner(), buffered))
}

/// Extract the three-digit HTTP status code from a status line.
fn parse_status_code(status_line: &str) -> Result<u16> {
    // Format: "HTTP/x.y NNN reason"
    let mut parts = status_line.splitn(3, ' ');

    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        bail!(
            "HTTP CONNECT: expected HTTP response, got: {:?}",
            status_line
        );
    }

    let code_str = parts
        .next()
        .with_context(|| format!("HTTP CONNECT: malformed status line: {:?}", status_line))?;

    let code: u16 = code_str
        .parse()
        .with_context(|| format!("HTTP CONNECT: invalid status code {:?}", code_str))?;

    Ok(code)
}

// ── Inline base64 encoder ─────────────────────────────────────────────────────

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode `input` as standard (padded) base64.
fn base64_encode(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };

        let combined = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((combined >> 18) & 0x3F) as usize]);
        out.push(B64_ALPHABET[((combined >> 12) & 0x3F) as usize]);

        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((combined >> 6) & 0x3F) as usize]);
        } else {
            out.push(b'=');
        }

        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(combined & 0x3F) as usize]);
        } else {
            out.push(b'=');
        }
    }

    // SAFETY: B64_ALPHABET contains only ASCII.
    unsafe { String::from_utf8_unchecked(out) }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn coalesced_response_preserves_tunnel_data_across_read_apis() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, server) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            );
            let (mut server, _) = server.unwrap();
            // Queue the complete response and greeting before the client reads.
            server
                .write_all(b"HTTP/1.1 200 OK\r\nProxy-Agent: test\r\n\r\nHELLO")
                .await
                .unwrap();
            let target = ProxyTarget::Domain {
                host: "example.test".into(),
                port: 22,
            };
            let mut stream = do_connect(client.unwrap(), &target, None).await.unwrap();
            assert!(
                stream.has_buffered_data(),
                "fixture must exercise prefetching"
            );
            std::future::poll_fn(|cx| stream.poll_read_ready(cx))
                .await
                .unwrap();
            let mut prefix = [0; 2];
            assert_eq!(stream.try_read(&mut prefix).unwrap(), 2);
            assert_eq!(&prefix, b"HE");
            let mut suffix = [0; 3];
            stream.read_exact(&mut suffix).await.unwrap();
            assert_eq!(&suffix, b"LLO");

            server.write_all(b"NEXT").await.unwrap();
            let mut next = [0; 4];
            stream.read_exact(&mut next).await.unwrap();
            assert_eq!(&next, b"NEXT");
        })
        .await
        .expect("tunnel data must remain readable");
    }

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn base64_credentials() {
        // "Aladdin:open sesame" → "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        assert_eq!(
            base64_encode(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn parse_status_code_ok() {
        assert_eq!(
            parse_status_code("HTTP/1.1 200 Connection established").unwrap(),
            200
        );
        assert_eq!(
            parse_status_code("HTTP/1.0 407 Proxy Auth Required").unwrap(),
            407
        );
    }

    #[test]
    fn parse_status_code_err() {
        assert!(parse_status_code("GARBAGE").is_err());
        assert!(parse_status_code("HTTP/1.1 abc reason").is_err());
    }

    #[tokio::test]
    async fn rejects_crlf_in_target_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let target = ProxyTarget::Domain {
            host: "evil.test\r\nX-Injected: 1".into(),
            port: 80,
        };
        assert!(do_connect(client, &target, None).await.is_err());
    }

    #[tokio::test]
    async fn rejects_eof_before_headers_complete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let (mut server, _) = server.unwrap();
        server.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        drop(server);
        let target = ProxyTarget::Domain {
            host: "example.test".into(),
            port: 80,
        };
        assert!(do_connect(client.unwrap(), &target, None).await.is_err());
    }

    #[tokio::test]
    async fn rejects_oversized_response_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let (mut server, _) = server.unwrap();
        let big = format!(
            "HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n",
            "a".repeat(MAX_RESPONSE_HEADER_BYTES + 1)
        );
        server.write_all(big.as_bytes()).await.unwrap();
        let target = ProxyTarget::Domain {
            host: "example.test".into(),
            port: 80,
        };
        assert!(do_connect(client.unwrap(), &target, None).await.is_err());
    }

    #[tokio::test]
    async fn rejects_unterminated_oversized_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let (mut server, _) = server.unwrap();
        let big = format!(
            "HTTP/1.1 200 OK\r\nX-Big: {}",
            "a".repeat(MAX_RESPONSE_HEADER_BYTES + 128)
        );
        server.write_all(big.as_bytes()).await.unwrap();
        let target = ProxyTarget::Domain {
            host: "example.test".into(),
            port: 80,
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            do_connect(client.unwrap(), &target, None),
        )
        .await
        .expect("do_connect must reject oversized unterminated line before EOF or timeout");
        assert!(result.is_err());
        drop(server);
    }

    #[tokio::test]
    async fn rejects_lone_cr_eof_in_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let (mut server, _) = server.unwrap();
        server.write_all(b"HTTP/1.1 200 OK\r\n\r").await.unwrap();
        drop(server);
        let target = ProxyTarget::Domain {
            host: "example.test".into(),
            port: 80,
        };
        assert!(do_connect(client.unwrap(), &target, None).await.is_err());
    }
}
