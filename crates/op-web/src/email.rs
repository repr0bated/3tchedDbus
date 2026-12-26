//! Email Sending for Magic Link Authentication
//!
//! Uses SMTP via lettre to send magic link emails, normally through the host's
//! own send-only Postfix (`deploy/mail-signup`), which keeps no address.

use anyhow::{Context, Result};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{
        dkim::{DkimConfig, DkimSigningAlgorithm, DkimSigningKey},
        header::ContentType,
    },
    transport::smtp::{
        authentication::Credentials,
        client::{AsyncSmtpConnection, AsyncTokioStream, Tls, TlsParameters},
        extension::ClientId,
    },
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tracing::info;

use crate::retention::EmailRetention;

const SIGNUP_SOCKET: &str = "/run/signup-mail/queue/private/signup-submit";

/// Lettre's existing-stream interface also covers TCP transports.
#[derive(Debug)]
struct SignupSocket(UnixStream);

impl AsyncRead for SignupSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SignupSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncTokioStream for SignupSocket {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "UNIX socket has no IP address"))
    }
}

/// Email configuration from environment
#[derive(Debug, Clone)]
pub struct EmailConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    pub smtp_pass: String,
    pub from_email: String,
    pub from_name: String,
    pub base_url: String,
    /// DKIM selector and PKCS#1 key file. Mail is signed when both are set.
    pub dkim_selector: String,
    pub dkim_key_file: String,
}

impl EmailConfig {
    /// Load from environment variables
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            smtp_host: std::env::var("SMTP_HOST").unwrap_or_default(),
            smtp_port: std::env::var("SMTP_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(587),
            smtp_user: std::env::var("SMTP_USER").unwrap_or_default(),
            smtp_pass: std::env::var("SMTP_PASS").unwrap_or_default(),
            from_email: std::env::var("SMTP_FROM_EMAIL").unwrap_or_default(),
            from_name: std::env::var("SMTP_FROM_NAME")
                .unwrap_or_else(|_| "3tched".to_string()),
            base_url: std::env::var("BASE_URL").unwrap_or_default(),
            dkim_selector: std::env::var("SMTP_DKIM_SELECTOR").unwrap_or_default(),
            dkim_key_file: std::env::var("SMTP_DKIM_KEY_FILE").unwrap_or_default(),
        })
    }

    /// Mail can be sent via the host's private submission socket or an authenticated relay.
    pub fn is_configured(&self) -> bool {
        !self.smtp_host.is_empty()
            && !self.from_email.is_empty()
            && !self.base_url.is_empty()
            && (self.is_local_relay() || self.has_credentials())
    }

    fn has_credentials(&self) -> bool {
        !self.smtp_user.is_empty() && !self.smtp_pass.is_empty()
    }

    /// The legacy loopback setting selects Postfix's protected UNIX socket.
    fn is_local_relay(&self) -> bool {
        let loopback = self.smtp_host == "localhost"
            || self
                .smtp_host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        self.smtp_port == 2525 && loopback
    }

    /// Sign the message for the sender's own domain, so receiving servers can
    /// tell it is ours.
    fn sign(&self, email: &mut Message) -> Result<()> {
        if self.dkim_selector.is_empty() || self.dkim_key_file.is_empty() {
            return Ok(());
        }
        let (_, domain) = self
            .from_email
            .rsplit_once('@')
            .context("SMTP_FROM_EMAIL has no domain")?;
        let pem = std::fs::read_to_string(&self.dkim_key_file)
            .with_context(|| format!("cannot read DKIM key {}", self.dkim_key_file))?;
        let key = DkimSigningKey::new(&pem, DkimSigningAlgorithm::Rsa)
            .context("DKIM key is not a PKCS#1 RSA key")?;
        email.sign(&DkimConfig::default_config(
            self.dkim_selector.clone(),
            domain.to_owned(),
            key,
        ));
        Ok(())
    }
}

/// Email sender
pub struct EmailSender {
    config: EmailConfig,
}

impl EmailSender {
    pub fn new(config: EmailConfig) -> Self {
        Self { config }
    }

    /// Whether this instance has a mail server to send with.
    pub fn is_configured(&self) -> bool {
        self.config.is_configured()
    }

    /// Send a magic link email. The link signs its holder in, so it is never
    /// logged, including when sending is not configured.
    pub async fn send_magic_link(&self, to_email: &str, token: &str) -> Result<()> {
        let magic_url = format!("{}/privacy/verify?token={}", self.config.base_url, token);
        let retention = EmailRetention::from_env();
        let shown_to = retention.for_log(to_email);
        anyhow::ensure!(self.is_configured(), "outgoing mail is not configured");
        let kept_note = if retention.keeps_email() {
            "This server keeps your email address on your account."
        } else {
            "We used your email address once, to send this message. We did not store it."
        };

        let mut email = Message::builder()
            .from(format!("{} <{}>", self.config.from_name, self.config.from_email).parse()?)
            .to(to_email.parse()?)
            .subject("Your 3tched sign-up link")
            .message_id(Some(format!(
                "<{}@{}>",
                uuid::Uuid::new_v4(),
                self.config.from_email.rsplit('@').next().unwrap_or_default()
            )))
            .header(ContentType::TEXT_HTML)
            .body(format!(
                r#"<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .button {{
            display: inline-block;
            background: #6366f1;
            color: white !important;
            padding: 12px 24px;
            text-decoration: none;
            border-radius: 6px;
            font-weight: 500;
        }}
        .footer {{ margin-top: 30px; color: #666; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Sign up for 3tched</h1>
        <p>Use the button below to finish signing up:</p>
        <p><a href="{}" class="button">Finish signing up</a></p>
        <p>Or copy this link: <code>{}</code></p>
        <p><strong>{}</strong></p>
        <p class="footer">
            This link works once and expires in 15 minutes.<br>
            If you didn't request this, you can ignore this email.
        </p>
    </div>
</body>
</html>"#,
                magic_url, magic_url, kept_note
            ))?;

        self.config.sign(&mut email)?;

        if self.config.is_local_relay() {
            tokio::time::timeout(Duration::from_secs(60), async {
                let socket = UnixStream::connect(SIGNUP_SOCKET).await?;
                let mut smtp = AsyncSmtpConnection::connect_with_transport(
                    Box::new(SignupSocket(socket)),
                    &ClientId::default(),
                )
                .await?;
                smtp.send(email.envelope(), &email.formatted()).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("sign-up SMTP submission timed out")??;
        } else {
            let tls = TlsParameters::new(self.config.smtp_host.clone())
                .context("smtp tls parameters")?;
            let mailer = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&self.config.smtp_host)
                .port(self.config.smtp_port)
                .tls(if self.config.smtp_port == 465 {
                    Tls::Wrapper(tls)
                } else {
                    Tls::Required(tls) // STARTTLS
                })
                .credentials(Credentials::new(
                    self.config.smtp_user.clone(),
                    self.config.smtp_pass.clone(),
                ))
                .build();
            mailer.send(email).await.with_context(|| {
                format!("Failed to send email via {}:{}", self.config.smtp_host, self.config.smtp_port)
            })?;
        }

        info!(
            "Sent magic link email to {} via {}:{}",
            shown_to, self.config.smtp_host, self.config.smtp_port
        );
        Ok(())
    }
}
