//! 一跳链路的加密会话。
//!
//! 用 Noise XX：双方静态 X25519 密钥互相认证，每跳都有前向保密，换钥靠重建连接。
//! 握手载荷里带入网凭证，把 X25519 静态密钥绑到 Ed25519 身份与网络成员身份上。
//!
//! 帧格式：2 字节大端长度 + 密文。长度前缀是明文，其余全部加密。

use std::net::SocketAddr;
use std::sync::Mutex;

use tokio::io::{split, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::identity::{CredError, Membership, NodeKeys, PublicId, Trust, KEY_LEN};
use crate::wire::{self, Message, MAX_FRAME};

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// 会话错误。
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("底层 IO 故障: {0}")]
    Io(#[from] std::io::Error),
    #[error("Noise 握手失败: {0}")]
    Noise(#[from] snow::Error),
    #[error("线格式不合法: {0}")]
    Wire(#[from] postcard::Error),
    #[error("对端凭证不可信: {0}")]
    Cred(#[from] CredError),
    #[error("Noise 未给出对端静态公钥")]
    NoStaticKey,
    #[error("帧长度超限: {0}")]
    TooLarge(usize),
}

/// 已认证的对端身份。
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    pub node: PublicId,
    pub dh: [u8; KEY_LEN],
    pub name: String,
    pub membership: Membership,
}

/// 一跳会话。
pub struct Session<S> {
    rx: ReadHalf<S>,
    tx: WriteHalf<S>,
    cipher: Mutex<snow::TransportState>,
    peer: Option<PeerIdentity>,
    remote: SocketAddr,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Session<S> {
    /// 主动发起握手。
    ///
    /// verify 为 None 表示不校验对端凭证，只用于「还没有网络凭证的新节点入网」。
    pub async fn dial(
        mut io: S,
        remote: SocketAddr,
        keys: &NodeKeys,
        me: Option<&Membership>,
        verify: Option<&Trust>,
        now: u64,
    ) -> Result<Self, SessionError> {
        let params = NOISE_PARAMS.parse().expect("常量参数串");
        let secret = keys.dh_secret();
        let mut handshake = snow::Builder::new(params)
            .local_private_key(secret.as_slice())
            .build_initiator()?;

        let mut buffer = vec![0u8; 512];
        let len = handshake.write_message(&[], &mut buffer)?;
        write_frame(&mut io, &buffer[..len]).await?;

        let second = read_frame(&mut io).await?;
        let mut plain = vec![0u8; MAX_FRAME];
        let len = handshake.read_message(&second, &mut plain)?;
        let peer_membership = decode_membership(&plain[..len])?;

        let payload = encode_membership(me)?;
        let len = handshake.write_message(&payload, &mut buffer)?;
        write_frame(&mut io, &buffer[..len]).await?;

        finish(io, remote, handshake, peer_membership, verify, now).await
    }

    /// 被动握手。
    pub async fn accept(
        mut io: S,
        remote: SocketAddr,
        keys: &NodeKeys,
        me: Option<&Membership>,
        verify: Option<&Trust>,
        now: u64,
    ) -> Result<Self, SessionError> {
        let params = NOISE_PARAMS.parse().expect("常量参数串");
        let secret = keys.dh_secret();
        let mut handshake = snow::Builder::new(params)
            .local_private_key(secret.as_slice())
            .build_responder()?;

        let first = read_frame(&mut io).await?;
        let mut plain = vec![0u8; MAX_FRAME];
        handshake.read_message(&first, &mut plain)?;

        let payload = encode_membership(me)?;
        let mut buffer = vec![0u8; 512];
        let len = handshake.write_message(&payload, &mut buffer)?;
        write_frame(&mut io, &buffer[..len]).await?;

        let third = read_frame(&mut io).await?;
        let mut plain = vec![0u8; MAX_FRAME];
        let len = handshake.read_message(&third, &mut plain)?;
        let peer_membership = decode_membership(&plain[..len])?;

        finish(io, remote, handshake, peer_membership, verify, now).await
    }

    /// 对端身份。没带凭证的对端返回 None。
    pub fn peer(&self) -> Option<&PeerIdentity> {
        self.peer.as_ref()
    }

    /// 对端地址。
    pub fn remote(&self) -> SocketAddr {
        self.remote
    }

    /// 对端在本跳的 Noise 静态公钥。
    pub fn peer_dh(&self) -> &[u8; KEY_LEN] {
        self.peer
            .as_ref()
            .map(|item| &item.dh)
            .unwrap_or(&ZERO_DH)
    }

    pub async fn send(&mut self, message: &Message) -> Result<(), SessionError> {
        let plain = wire::encode(message);
        let mut out = vec![0u8; plain.len() + 64];
        let len = {
            let mut cipher = self.cipher.lock().expect("锁未中毒");
            cipher.write_message(&plain, &mut out)?
        };
        write_frame(&mut self.tx, &out[..len]).await
    }

    pub async fn recv(&mut self) -> Result<Message, SessionError> {
        let sealed = read_frame(&mut self.rx).await?;
        let mut plain = vec![0u8; MAX_FRAME];
        let len = {
            let mut cipher = self.cipher.lock().expect("锁未中毒");
            cipher.read_message(&sealed, &mut plain)?
        };
        Ok(wire::decode(&plain[..len])?)
    }
}

const ZERO_DH: [u8; KEY_LEN] = [0u8; KEY_LEN];

async fn finish<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    io: S,
    remote: SocketAddr,
    handshake: snow::HandshakeState,
    peer_membership: Option<Membership>,
    verify: Option<&Trust>,
    now: u64,
) -> Result<Session<S>, SessionError> {
    let remote_key: [u8; KEY_LEN] = handshake
        .get_remote_static()
        .ok_or(SessionError::NoStaticKey)?
        .try_into()
        .map_err(|_| SessionError::NoStaticKey)?;
    let cipher = handshake.into_transport_mode()?;

    let peer = match (peer_membership, verify) {
        (Some(membership), Some(trust)) => {
            membership.verify(trust, now)?;
            if !membership.binds(&remote_key) {
                return Err(CredError::DhMismatch.into());
            }
            Some(PeerIdentity {
                node: membership.body.node,
                dh: remote_key,
                name: membership.body.name.clone(),
                membership,
            })
        }
        _ => None,
    };

    let (rx, tx) = split(io);
    Ok(Session {
        rx,
        tx,
        cipher: Mutex::new(cipher),
        peer,
        remote,
    })
}

fn encode_membership(me: Option<&Membership>) -> Result<Vec<u8>, SessionError> {
    Ok(postcard::to_allocvec(&me)?)
}

fn decode_membership(bytes: &[u8]) -> Result<Option<Membership>, SessionError> {
    Ok(postcard::from_bytes(bytes)?)
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, data: &[u8]) -> Result<(), SessionError> {
    if data.len() > MAX_FRAME {
        return Err(SessionError::TooLarge(data.len()));
    }
    writer.write_all(&(data.len() as u16).to_be_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, SessionError> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await?;
    let len = u16::from_be_bytes(head) as usize;
    if len > MAX_FRAME {
        return Err(SessionError::TooLarge(len));
    }
    let mut buffer = vec![0u8; len];
    reader.read_exact(&mut buffer).await?;
    Ok(buffer)
}
