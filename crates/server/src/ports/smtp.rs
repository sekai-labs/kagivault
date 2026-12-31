//! Minimal async SMTP `MailerPort` implementation for production mail delivery.
//!
//! Requires TLS before `AUTH PLAIN`: either STARTTLS upgrade or implicit TLS.
//! Never logs credentials or recipient addresses.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kagivault_application::ports::{MailerError, MailerPort};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, crypto};

use crate::config::{MailConfig, MailTlsMode};

/// A connected SMTP stream, plaintext before STARTTLS or TLS afterwards.
enum SmtpStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SmtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SmtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Production SMTP mailer. Connections always use TLS before authentication.
pub struct SmtpMailer {
    config: MailConfig,
    public_origin: String,
}

impl fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpMailer")
            .field("config", &self.config)
            .field("public_origin", &self.public_origin)
            .finish()
    }
}

impl SmtpMailer {
    /// Creates an `SmtpMailer` from validated [`MailConfig`] and the external origin.
    #[must_use]
    pub fn new(config: MailConfig, public_origin: &str) -> Self {
        Self {
            config,
            public_origin: public_origin.trim_end_matches('/').to_owned(),
        }
    }

    #[allow(deprecated)]
    fn tls_connector() -> Result<TlsConnector, MailerError> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = Arc::new(crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| MailerError::DeliveryFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    }

    async fn connect(&self) -> Result<BufReader<SmtpStream>, MailerError> {
        let server_name = ServerName::try_from(self.config.host.clone())
            .map_err(|_| MailerError::DeliveryFailed)?;
        let connector = Self::tls_connector()?;
        let tcp = TcpStream::connect((self.config.host.as_str(), self.config.port))
            .await
            .map_err(|_| MailerError::DeliveryFailed)?;
        let stream = match self.config.tls_mode {
            MailTlsMode::Implicit => {
                let tls = connector
                    .connect(server_name.clone(), tcp)
                    .await
                    .map_err(|_| MailerError::DeliveryFailed)?;
                SmtpStream::Tls(Box::new(tls))
            }
            MailTlsMode::Starttls => SmtpStream::Plain(tcp),
        };
        let mut reader = BufReader::new(stream);
        read_response(&mut reader, "220").await?;
        let capabilities = send_ehlo(&mut reader).await?;
        if self.config.tls_mode == MailTlsMode::Starttls {
            if !capabilities
                .iter()
                .any(|line| line.to_ascii_uppercase().contains("STARTTLS"))
            {
                return Err(MailerError::DeliveryFailed);
            }
            send_line(&mut reader, "STARTTLS\r\n").await?;
            read_response(&mut reader, "220").await?;
            let tcp = match reader.into_inner() {
                SmtpStream::Plain(stream) => stream,
                SmtpStream::Tls(_) => return Err(MailerError::DeliveryFailed),
            };
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| MailerError::DeliveryFailed)?;
            reader = BufReader::new(SmtpStream::Tls(Box::new(tls)));
            let _ = send_ehlo(&mut reader).await?;
        }
        Ok(reader)
    }

    async fn send_mail(&self, to: &str, subject: &str, body: &str) -> Result<(), MailerError> {
        if to.contains(['\r', '\n']) {
            return Err(MailerError::DeliveryFailed);
        }
        let mut reader = self.connect().await?;

        let pass = core::str::from_utf8(self.config.password.expose())
            .map_err(|_| MailerError::DeliveryFailed)?;
        let auth_raw = format!("\0{}\0{}", self.config.username, pass);
        let auth_b64 = STANDARD.encode(auth_raw.as_bytes());
        send_line(&mut reader, &format!("AUTH PLAIN {auth_b64}\r\n")).await?;
        read_response(&mut reader, "235").await?;

        send_line(
            &mut reader,
            &format!("MAIL FROM:<{}>\r\n", self.config.from),
        )
        .await?;
        read_response(&mut reader, "250").await?;
        send_line(&mut reader, &format!("RCPT TO:<{to}>\r\n")).await?;
        read_response(&mut reader, "250").await?;
        send_line(&mut reader, "DATA\r\n").await?;
        read_response(&mut reader, "354").await?;

        let data = format!(
            "From: {}\r\nTo: {to}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n",
            self.config.from
        );
        let stuffed = data.replace("\r\n.", "\r\n..");
        send_line(&mut reader, &format!("{stuffed}.\r\n")).await?;
        read_response(&mut reader, "250").await?;
        let _ = send_line(&mut reader, "QUIT\r\n").await;
        Ok(())
    }
}

async fn send_line(reader: &mut BufReader<SmtpStream>, line: &str) -> Result<(), MailerError> {
    let stream = reader.get_mut();
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|_| MailerError::DeliveryFailed)?;
    stream
        .flush()
        .await
        .map_err(|_| MailerError::DeliveryFailed)
}

async fn send_ehlo(reader: &mut BufReader<SmtpStream>) -> Result<Vec<String>, MailerError> {
    send_line(reader, "EHLO kagivault\r\n").await?;
    read_response(reader, "250").await
}

/// Reads one complete SMTP reply and returns its text lines without status codes.
async fn read_response(
    reader: &mut BufReader<SmtpStream>,
    expected: &str,
) -> Result<Vec<String>, MailerError> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|_| MailerError::DeliveryFailed)?;
        if n == 0 {
            return Err(MailerError::DeliveryFailed);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.get(..3) != Some(expected) {
            return Err(MailerError::DeliveryFailed);
        }
        let bytes = trimmed.as_bytes();
        let separator = bytes.get(3).copied();
        if separator != Some(b' ') && separator != Some(b'-') && bytes.len() != 3 {
            return Err(MailerError::DeliveryFailed);
        }
        lines.push(trimmed.get(4..).unwrap_or("").to_owned());
        if separator != Some(b'-') {
            return Ok(lines);
        }
    }
}

#[async_trait]
impl MailerPort for SmtpMailer {
    async fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let encoded: String = url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
        let body = format!(
            "An account verification was requested for your Kagivault account.\n\nOpen this link to verify:\n{}/app/vault?verify={encoded}\n\nOr paste this token on the sign-in page:\n\n{token}\n\nIf you did not request this, you can ignore this message.",
            self.public_origin
        );
        self.send_mail(to, "Kagivault — Verify your email address", &body)
            .await
    }

    async fn send_invitation(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let body = format!(
            "You have been invited to join a Kagivault deployment.\n\nCreate your account at:\n{}/app/vault\n\nUse this invitation token during registration:\n\n{token}\n",
            self.public_origin
        );
        self.send_mail(to, "Kagivault — You have been invited", &body)
            .await
    }

    async fn send_security_notice(&self, to: &str, summary: &str) -> Result<(), MailerError> {
        self.send_mail(to, "Kagivault — Security notification", summary)
            .await
    }
}
