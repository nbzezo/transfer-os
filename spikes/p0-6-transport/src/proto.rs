//! Khung tin, thông điệp, TLS tự ký và mã ghép đôi 6 số.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::pack::{ChunkRec, Index};

pub const VERSION: u32 = 1;
/// Trước khi hai bên đồng ý, chỉ nhận khung nhỏ (ai trong LAN cũng kết nối được).
pub const SMALL: usize = 64 * 1024;
/// Sau khi đồng ý: index/danh sách khối có thể lớn.
pub const BIG: usize = 256 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Msg {
    /// R→S: cam kết `commit = blake3(nonce_r)` trước khi thấy nonce của S.
    Hello { version: u32, commit: [u8; 32] },
    /// S→R
    Nonce { version: u32, nonce: [u8; 32] },
    /// R→S: mở cam kết.
    Reveal { nonce: [u8; 32] },
    /// R→S: người dùng máy nhận đồng ý; kèm các khối đã có (để tiếp tục).
    Accept { have: Vec<ChunkRec> },
    /// R→S
    Reject,
    /// S→R, ngay sau là một khung thô chứa dữ liệu zstd của khối.
    Chunk(ChunkRec),
    /// S→R: hết khối, gửi index.
    Index(Index),
    /// R→S: kết quả giải gói và kiểm băm.
    Done { ok: bool, msg: String },
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, b: &[u8]) -> Result<()> {
    w.write_all(&u32::try_from(b.len())?.to_le_bytes()).await?;
    w.write_all(b).await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let len = r.read_u32_le().await? as usize;
    if len > max {
        bail!("khung quá lớn: {len} byte (tối đa {max})");
    }
    let mut b = vec![0; len];
    r.read_exact(&mut b).await?;
    Ok(b)
}

pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<()> {
    write_frame(w, &serde_json::to_vec(m)?).await?;
    w.flush().await?;
    Ok(())
}

pub async fn recv<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Msg> {
    Ok(serde_json::from_slice(&read_frame(r, max).await?)?)
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn random32() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| anyhow!("không lấy được số ngẫu nhiên"))?;
    Ok(b)
}

/// Chứng chỉ tự ký mới cho mỗi lần chạy.
pub fn new_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let ck = rcgen::generate_simple_self_signed(vec!["xfer".to_string()])?;
    let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    Ok((ck.cert.der().clone(), key.into()))
}

/// Nhận mọi chứng chỉ (không có CA), nhưng vẫn kiểm chữ ký bắt tay để chắc bên kia giữ khóa riêng.
/// Danh tính được xác nhận bằng mã 6 số do người dùng so.
#[derive(Debug)]
struct AnyPeer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyPeer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for AnyPeer {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let p = provider();
    let cfg = ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyPeer(p)))
        .with_single_cert(vec![cert], key)?;
    Ok(Arc::new(cfg))
}

pub fn client_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>> {
    let p = provider();
    let cfg = ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyPeer(p)))
        .with_client_auth_cert(vec![cert], key)?;
    Ok(Arc::new(cfg))
}

pub fn peer_cert(certs: Option<&[CertificateDer<'static>]>) -> Result<Vec<u8>> {
    Ok(certs
        .and_then(|c| c.first())
        .context("bên kia không gửi chứng chỉ")?
        .to_vec())
}

/// Mã 6 số = băm(vân tay hai chứng chỉ đã sắp xếp, nonce gửi, nonce nhận).
/// Nonce có cam kết trước nên kẻ đứng giữa không thể thử nhiều chứng chỉ để làm hai mã trùng nhau.
pub fn pair_code(cert_a: &[u8], cert_b: &[u8], nonce_s: &[u8; 32], nonce_r: &[u8; 32]) -> String {
    let (fa, fb) = (blake3::hash(cert_a), blake3::hash(cert_b));
    let (lo, hi) = if fa.as_bytes() <= fb.as_bytes() {
        (fa, fb)
    } else {
        (fb, fa)
    };
    let mut h = blake3::Hasher::new_derive_key("transfer-os xfer pairing code v1");
    h.update(lo.as_bytes())
        .update(hi.as_bytes())
        .update(nonce_s)
        .update(nonce_r);
    let n = u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 byte"));
    format!("{:06}", n % 1_000_000)
}

/// Phía nhận (máy chủ TLS): cam kết → nhận nonce → mở cam kết.
pub async fn pair_as_receiver<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    mine: &[u8],
    peer: &[u8],
) -> Result<String> {
    let nr = random32()?;
    send(
        s,
        &Msg::Hello {
            version: VERSION,
            commit: *blake3::hash(&nr).as_bytes(),
        },
    )
    .await?;
    let ns = match recv(s, SMALL).await? {
        Msg::Nonce {
            version: VERSION,
            nonce,
        } => nonce,
        m => bail!("bắt tay sai: {m:?}"),
    };
    send(s, &Msg::Reveal { nonce: nr }).await?;
    Ok(pair_code(mine, peer, &ns, &nr))
}

/// Phía gửi (máy khách TLS).
pub async fn pair_as_sender<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    mine: &[u8],
    peer: &[u8],
) -> Result<String> {
    let commit = match recv(s, SMALL).await? {
        Msg::Hello {
            version: VERSION,
            commit,
        } => commit,
        m => bail!("bắt tay sai (khác phiên bản?): {m:?}"),
    };
    let ns = random32()?;
    send(
        s,
        &Msg::Nonce {
            version: VERSION,
            nonce: ns,
        },
    )
    .await?;
    let nr = match recv(s, SMALL).await? {
        Msg::Reveal { nonce } => nonce,
        m => bail!("bắt tay sai: {m:?}"),
    };
    if blake3::hash(&nr).as_bytes() != &commit {
        bail!("máy nhận không giữ đúng cam kết ghép đôi");
    }
    Ok(pair_code(mine, peer, &ns, &nr))
}

#[derive(clap::Args, Clone)]
pub struct PairOpts {
    /// Tự đồng ý ghép đôi, không hỏi (chỉ dùng khi test)
    #[arg(long)]
    pub auto_accept: bool,
    /// Chỉ đồng ý khi mã ghép đôi đúng bằng giá trị này
    #[arg(long)]
    pub code: Option<String>,
}

/// Hiện mã và hỏi người dùng. Trả về true nếu đồng ý.
pub async fn confirm(code: &str, o: &PairOpts) -> Result<bool> {
    println!("@code {code}");
    eprintln!("Mã ghép đôi: {} {}", &code[..3], &code[3..]);
    if let Some(want) = &o.code {
        return Ok(want == code);
    }
    if o.auto_accept {
        return Ok(true);
    }
    eprint!("Máy bên kia có hiện đúng mã này không? Gõ y để đồng ý: ");
    let line = tokio::task::spawn_blocking(|| {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).map(|_| s)
    })
    .await??;
    Ok(line.trim().eq_ignore_ascii_case("y"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_symmetric_and_binds_every_input() {
        let (a, b, n1, n2) = (b"cert-a", b"cert-b", [1; 32], [2; 32]);
        let c = pair_code(a, b, &n1, &n2);
        assert_eq!(c.len(), 6);
        assert_eq!(c, pair_code(b, a, &n1, &n2), "hai phía phải ra cùng mã");
        assert_ne!(
            c,
            pair_code(a, b"cert-m", &n1, &n2),
            "đổi chứng chỉ phải đổi mã"
        );
        assert_ne!(c, pair_code(a, b, &[3; 32], &n2), "đổi nonce phải đổi mã");
        assert_ne!(c, pair_code(a, b, &n1, &[3; 32]));
    }
}
