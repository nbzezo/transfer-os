//! Khung tin, thông điệp, TLS tự ký và mã ghép đôi (từ spike P0-6, ADR 0004).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Error;

/// Spike P0-6 là 1; bản 2 thêm blob; bản 3 (ADR 0011) tách `agreed`/`info` khỏi `open`, `raw_len`; bản 4
/// (ADR 0016 mục 6, 7): danh sách gói nền trong `info`, `fetch`/`fetch_nack`, `open.base`, `open.apply_bytes`;
/// `prune`/`pruned`/`prune_nack` (ADR 0015 mục 7).
pub(crate) const VERSION: u32 = 4;
/// Trước khi hai bên đồng ý chỉ nhận khung nhỏ (ai trong LAN cũng kết nối được).
pub(crate) const SMALL: usize = 64 * 1024;
/// Danh sách blob đã có: chỉ đọc **sau khi** máy gửi đã đồng ý mã.
pub(crate) const BIG: usize = 256 * 1024 * 1024;
/// Dữ liệu blob đi theo từng mẩu; mỗi mẩu có timeout riêng (phát hiện treo, không giới hạn cỡ blob).
pub(crate) const PIECE: usize = 1 << 20;
/// Chờ bên kia đóng sau thông điệp cuối.
const LINGER: Duration = Duration::from_secs(1);

pub(crate) type Fingerprint = [u8; 32];

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub(crate) enum Msg {
    /// R→S. `commit = blake3(nonce_r)`: ghép đôi mới; `None`: tiếp tục với máy đã ghim.
    Hello {
        version: u32,
        commit: Option<[u8; 32]>,
    },
    /// S→R
    Nonce { nonce: [u8; 32] },
    /// R→S: mở cam kết.
    Reveal { nonce: [u8; 32] },
    /// S→R: người dùng máy gửi đồng ý mã; hoặc, sau `hello{commit: None}`, máy gửi cũng đã ghim
    /// máy nhận và tiếp tục.
    Agreed,
    /// S→R, chỉ sau `hello{commit: None}`: máy gửi chưa ghim máy nhận (mất `info`), xin ghép lại.
    Repair,
    /// R→S, sau khi cả hai đã đồng ý (hoặc nối lại máy đã ghim): thông tin máy đích (JSON do agent
    /// dựng, ví dụ chỗ trống), chuyển nguyên. Hai bên ghim nhau ở bước này. `bases` (ADR 0016 mục 6): gói
    /// gửi trước dùng làm nền được trên **kết nối này** (rỗng nếu kết nối chưa từng được ghép bằng mã).
    Info {
        target: Opaque,
        #[serde(default)]
        bases: Vec<BaseCandidate>,
    },
    /// S→R, sau `info`, trước `open` (đã qua `agreed`): lấy `manifest.json`/`index.json`
    /// của một gói trong `info.bases`. Trả `put` + dữ liệu + `seal`, hoặc `fetch_nack`.
    Fetch { package_id: String, name: String },
    /// R→S: không trả blob `name` của `fetch`; lý do là một giá trị cố định (không chuỗi tự do).
    FetchNack { name: String, reason: FetchRefusal },
    /// S→R: gói sẽ gửi. `total_bytes`: byte gốc phải truyền (tiến độ; đoạn mượn gói nền không tính);
    /// `apply_bytes`: byte gốc sẽ ghi khi áp (kiểm chỗ trống). Gói thường: hai số bằng nhau. `base`: gói
    /// nền (ADR 0016), phải có trong `info.bases` của kết nối này.
    Open {
        package_id: String,
        total_bytes: u64,
        apply_bytes: u64,
        #[serde(default)]
        base: Option<String>,
    },
    /// R→S: nhận gói này; kèm blob đã có của gói.
    Accept { have: Vec<Have> },
    /// R→S
    Reject { msg: String },
    /// R→S, trả `open` có `base`: không nhận gói tăng dần trên gói nền này (lý do cố định). Kết nối đóng
    /// sau đó; máy gửi gửi lại bản đầy đủ được.
    RejectBase { reason: FetchRefusal },
    /// R→S, trả `open`: máy nhận không nhận gói mã này lúc này (lý do cố định, ADR 0016 mục 5). Chưa ghi byte
    /// nào vào thư mục gói; kết nối đóng sau đó.
    RejectOpen { reason: OpenRefusal },
    /// S→R, ngay sau là đúng `len` byte dữ liệu rồi `seal`. `raw_len`: byte gốc trước nén (tiến độ).
    Put {
        name: String,
        len: u64,
        raw_len: u64,
    },
    /// S→R: băm của dữ liệu vừa gửi (máy gửi băm trong lúc gửi, không chờ băm trước).
    Seal { blake3: String },
    /// R→S: đã kiểm băm, fsync, đổi tên, ghi `received.jsonl`.
    Ack { name: String },
    /// R→S: không nhận blob này (sai băm, ổ đầy...).
    Nack { name: String, msg: String },
    /// S→R, sau `put(index.json)` và trước `put(manifest.json)` (đúng thứ tự writer; ADR 0015 mục 7): dọn khối
    /// thừa của lần ghi trước theo `index.json` máy nhận đã kiểm băm trong kết nối này. Không mang dữ liệu: máy
    /// gửi không chỉ định được giữ hay xóa gì. Trả `pruned`, hoặc `prune_nack` rồi đóng kết nối.
    Prune,
    /// R→S: đã dọn.
    Pruned,
    /// R→S: không dọn (lý do cố định); kết nối đóng sau đó.
    PruneNack { reason: PruneRefusal },
    /// S→R
    Finish,
    /// R→S: gói đủ và hợp lệ (đã kiểm manifest, index, mọi khối). Hỏng thì `reject` thay cho `done`.
    Done,
    /// Hai chiều: hủy ghép đôi (ADR 0009 mục 2), gửi được ở mọi bước chờ. Bên nhận dừng, báo
    /// `PeerCancelled`.
    Cancel { reason: String },
}

impl Msg {
    /// Tên loại thông điệp, để báo lỗi mà không trích nội dung (ADR 0008).
    pub(crate) fn tag(&self) -> &'static str {
        match self {
            Msg::Hello { .. } => "hello",
            Msg::Nonce { .. } => "nonce",
            Msg::Reveal { .. } => "reveal",
            Msg::Agreed => "agreed",
            Msg::Repair => "repair",
            Msg::Info { .. } => "info",
            Msg::Fetch { .. } => "fetch",
            Msg::FetchNack { .. } => "fetch_nack",
            Msg::Open { .. } => "open",
            Msg::Accept { .. } => "accept",
            Msg::Reject { .. } => "reject",
            Msg::RejectBase { .. } => "reject_base",
            Msg::RejectOpen { .. } => "reject_open",
            Msg::Put { .. } => "put",
            Msg::Seal { .. } => "seal",
            Msg::Ack { .. } => "ack",
            Msg::Nack { .. } => "nack",
            Msg::Prune => "prune",
            Msg::Pruned => "pruned",
            Msg::PruneNack { .. } => "prune_nack",
            Msg::Finish => "finish",
            Msg::Done => "done",
            Msg::Cancel { .. } => "cancel",
        }
    }
}

/// Chuỗi chuyển nguyên, không in ra `Debug` (có thể chứa thông tin máy đích).
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Opaque(pub String);

impl std::fmt::Debug for Opaque {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} byte>", self.0.len())
    }
}

/// Gói gửi trước máy nhận cho dùng làm nền (ADR 0016 mục 6). `source_hostname` chỉ để người dùng nhận ra,
/// không để phân quyền; `Debug` không in nó (log chỉ có mã gói và số byte).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BaseCandidate {
    pub package_id: String,
    pub created_unix: i64,
    pub source_hostname: String,
}

impl std::fmt::Debug for BaseCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseCandidate")
            .field("package_id", &self.package_id)
            .finish_non_exhaustive()
    }
}

/// Lý do máy nhận không trả blob của gói nền (`fetch_nack`) hay không nhận `open.base`. Giá trị cố định trên
/// dây; máy gửi hiện lời tương ứng.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum FetchRefusal {
    /// Không có trong danh sách gói nền của kết nối này (không có gói đó, chưa đủ, không phải gói gửi trước...).
    #[error("Máy nhận không có bản gửi trước này để làm nền; gửi lại bản đầy đủ.")]
    NotListed,
    /// Gói gửi trước không mã hóa: không làm nền qua mạng (ADR 0016 mục 6).
    #[error("Bản gửi trước chưa mã hóa, không dùng làm nền qua mạng được; gửi lại bản đầy đủ.")]
    NotEncrypted,
    /// Gói đang hoặc đã được áp trên máy nhận.
    #[error("Gói gửi trước đã được áp; hoàn tác lần áp đó rồi nhận lại.")]
    Applied,
    /// Máy nhận không đọc được blob (lỗi đĩa, quá lớn).
    #[error("Máy nhận không đọc được bản gửi trước; gửi lại bản đầy đủ.")]
    Unreadable,
}

/// Lý do máy nhận không nhận `open` của một gói (`reject_open`, ADR 0016 mục 5): gói cùng mã trên máy nhận
/// không được ghi đè. Giá trị cố định trên dây; máy gửi hiện lời tương ứng.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum OpenRefusal {
    /// Gói cùng mã đang được áp trên máy nhận.
    #[error("Máy nhận đang áp gói này nên không nhận lại; chờ áp xong.")]
    Applying,
    /// Gói cùng mã đã được áp trên máy nhận (hoặc máy nhận không chắc là chưa áp).
    #[error("Máy nhận đã áp gói này nên không nhận lại; hoàn tác lần áp đó rồi gửi lại.")]
    Applied,
    /// Gói cùng mã đang là gói nền của một lần nhận dở trên máy nhận.
    #[error("Gói này đang là gói nền của một lần nhận dở trên máy nhận nên không nhận lại.")]
    InUseAsBase,
}

/// Lý do máy nhận không dọn khối thừa (`prune_nack`, ADR 0015 mục 7). Giá trị cố định trên dây.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum PruneRefusal {
    /// Chưa có `index.json` nhận và kiểm băm trong kết nối này.
    #[error("máy nhận chưa có index.json của lần ghi này nên không dọn khối cũ")]
    NoIndex,
    /// Đã dọn một lần theo `index.json` này.
    #[error("máy nhận đã dọn khối cũ theo index.json này")]
    Repeated,
    /// `manifest.json` tới trước khi dọn (writer luôn dọn trước manifest).
    #[error("manifest.json tới trước khi dọn khối cũ")]
    ManifestFirst,
    /// `index.json` đã nhận không đọc được hoặc thuộc gói khác.
    #[error("index.json đã nhận không hợp lệ")]
    BadIndex,
    /// Gói đang hoặc đã được áp trên máy nhận.
    #[error("gói đang hoặc đã được áp trên máy nhận")]
    Applied,
    /// Gói đang là gói nền của một lần nhận khác trên máy nhận.
    #[error("gói đang là gói nền của một lần nhận khác trên máy nhận")]
    InUseAsBase,
    /// Máy nhận chưa kiểm được trạng thái gói (chưa đặt `set_prune_check`): mặc định từ chối.
    #[error("máy nhận chưa hỗ trợ dọn khối cũ cho gói mã hóa")]
    NotReady,
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Have {
    pub name: String,
    pub blake3: String,
    #[serde(default)]
    pub raw_len: u64,
}

pub(crate) async fn timed<T>(
    t: Duration,
    what: &'static str,
    f: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(t, f)
        .await
        .map_err(|_| io::Error::from(Error::Timeout(what)))?
}

pub(crate) async fn send<S: AsyncWrite + Unpin>(s: &mut S, m: &Msg, t: Duration) -> io::Result<()> {
    let b = serde_json::to_vec(m)?;
    let len = u32::try_from(b.len()).map_err(io::Error::other)?;
    timed(t, "gửi", async {
        s.write_all(&len.to_le_bytes()).await?;
        s.write_all(&b).await?;
        s.flush().await
    })
    .await
}

pub(crate) async fn recv<S: AsyncRead + Unpin>(
    s: &mut S,
    max: usize,
    t: Duration,
    what: &'static str,
) -> io::Result<Msg> {
    timed(t, what, async {
        let len = s.read_u32_le().await? as usize;
        if len > max {
            return Err(Error::Protocol(format!("khung quá lớn: {len} byte")).into());
        }
        let mut b = vec![0; len];
        s.read_exact(&mut b).await?;
        match serde_json::from_slice(&b) {
            Ok(Msg::Cancel { reason }) => Err(Error::PeerCancelled(clip(&reason)).into()),
            Ok(m) => Ok(m),
            // Không trích nội dung (thông báo của serde có thể chép lại giá trị lạ).
            Err(e) => {
                let why = match e.classify() {
                    serde_json::error::Category::Syntax => "sai cú pháp",
                    serde_json::error::Category::Data => "sai kiểu hoặc loại thông điệp lạ",
                    serde_json::error::Category::Eof => "thiếu dữ liệu",
                    serde_json::error::Category::Io => "lỗi đọc",
                };
                Err(Error::Protocol(format!("không giải được thông điệp ({why})")).into())
            }
        }
    })
    .await
}

/// Gửi thông điệp cuối (`cancel`, `reject`) rồi đóng êm: báo đóng TLS, đọc bỏ những gì bên kia còn gửi
/// tới khi nó đóng (tối đa `LINGER`). Đóng khi còn dữ liệu chưa đọc thì Windows gửi RST và bên kia có
/// thể mất thông điệp cuối.
pub(crate) async fn last_word<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    m: &Msg,
    t: Duration,
) -> io::Result<()> {
    send(s, m, t).await?;
    let _ = tokio::time::timeout(LINGER, async {
        let _ = s.shutdown().await;
        let mut b = [0u8; 4096];
        while s.read(&mut b).await.is_ok_and(|n| n > 0) {}
    })
    .await;
    Ok(())
}

pub(crate) fn cancel_msg(reason: &str) -> Msg {
    Msg::Cancel {
        reason: reason.into(),
    }
}

/// Gửi dữ liệu theo mẩu, băm từng mẩu ngay trước khi gửi; trả băm hex.
pub(crate) async fn write_data<S: AsyncWrite + Unpin>(
    s: &mut S,
    data: &[u8],
    t: Duration,
) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    for p in data.chunks(PIECE) {
        h.update(p);
        timed(t, "gửi dữ liệu", s.write_all(p)).await?;
    }
    Ok(h.finalize().to_hex().to_string())
}

/// Chuỗi từ máy khác để hiện/ghi log: bỏ ký tự điều khiển, tối đa 200 ký tự (cắt theo ký tự,
/// không theo byte: cắt giữa ký tự nhiều byte làm panic).
pub(crate) fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

pub(crate) fn unexpected(m: &Msg) -> io::Error {
    Error::Protocol(format!("thông điệp không mong đợi: {}", m.tag())).into()
}

/// `reject` do máy bên kia gửi (có thể là máy chưa ghép đôi): ghi rõ nguồn.
pub(crate) fn remote_reject(msg: &str) -> io::Error {
    Error::Rejected(format!("máy bên kia báo: {}", clip(msg))).into()
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub(crate) fn random32() -> io::Result<[u8; 32]> {
    let mut b = [0; 32];
    provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| io::Error::other("không lấy được số ngẫu nhiên"))?;
    Ok(b)
}

/// Chứng chỉ tự ký (ECDSA P-256), tạo mới cho mỗi `NetSender`/`NetReceiver`.
pub(crate) struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    pub fp: Fingerprint,
}

impl Identity {
    pub fn new() -> io::Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec!["transfer-os".to_string()])
            .map_err(io::Error::other)?;
        let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()).into();
        let cert = ck.cert.der().clone();
        Ok(Self {
            fp: *blake3::hash(&cert).as_bytes(),
            cert,
            key,
        })
    }

    pub fn server_config(&self) -> io::Result<Arc<ServerConfig>> {
        let p = provider();
        let cfg = ServerConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(Arc::new(AnyPeer(p)))
            .with_single_cert(vec![self.cert.clone()], self.key.clone_key())
            .map_err(io::Error::other)?;
        Ok(Arc::new(cfg))
    }

    pub fn client_config(&self) -> io::Result<Arc<ClientConfig>> {
        let p = provider();
        let cfg = ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyPeer(p)))
            .with_client_auth_cert(vec![self.cert.clone()], self.key.clone_key())
            .map_err(io::Error::other)?;
        Ok(Arc::new(cfg))
    }
}

pub(crate) fn server_name() -> ServerName<'static> {
    ServerName::DnsName("transfer-os".try_into().expect("tên hợp lệ"))
}

pub(crate) fn peer_fp(certs: Option<&[CertificateDer<'static>]>) -> io::Result<Fingerprint> {
    let c = certs
        .and_then(|c| c.first())
        .ok_or_else(|| io::Error::from(Error::Protocol("bên kia không gửi chứng chỉ".into())))?;
    Ok(*blake3::hash(c).as_bytes())
}

/// Khóa riêng của phiên TLS này (RFC 5705): kẻ đứng giữa có hai phiên khác nhau → hai mã khác nhau.
pub(crate) fn exporter<D>(c: &rustls::ConnectionCommon<D>) -> io::Result<[u8; 32]> {
    c.export_keying_material([0; 32], b"EXPORTER-transfer-os-pairing-v2", None)
        .map_err(io::Error::other)
}

/// Mã 6 số = băm(vân tay hai chứng chỉ đã sắp xếp, khóa phiên TLS, nonce gửi, nonce nhận).
pub(crate) fn pair_code(
    a: &Fingerprint,
    b: &Fingerprint,
    ekm: &[u8; 32],
    nonce_s: &[u8; 32],
    nonce_r: &[u8; 32],
) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = blake3::Hasher::new_derive_key("transfer-os pairing code v2");
    h.update(lo)
        .update(hi)
        .update(ekm)
        .update(nonce_s)
        .update(nonce_r);
    let n = u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 byte"));
    format!("{:06}", n % 1_000_000)
}

/// Nhận mọi chứng chỉ (không có CA) nhưng vẫn kiểm chữ ký bắt tay: bên kia phải giữ khóa riêng.
/// Danh tính do người dùng xác nhận bằng mã 6 số, sau đó ghim vân tay.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_symmetric_and_binds_every_input() {
        let (a, b, k, n1, n2) = ([1; 32], [2; 32], [9; 32], [3; 32], [4; 32]);
        let c = pair_code(&a, &b, &k, &n1, &n2);
        assert_eq!(c.len(), 6);
        assert_eq!(c, pair_code(&b, &a, &k, &n1, &n2), "hai phía cùng mã");
        assert_ne!(c, pair_code(&a, &[5; 32], &k, &n1, &n2), "đổi chứng chỉ");
        assert_ne!(c, pair_code(&a, &b, &[8; 32], &n1, &n2), "đổi phiên TLS");
        assert_ne!(c, pair_code(&a, &b, &k, &[5; 32], &n2), "đổi nonce gửi");
        assert_ne!(c, pair_code(&a, &b, &k, &n1, &[5; 32]), "đổi nonce nhận");
    }
}
