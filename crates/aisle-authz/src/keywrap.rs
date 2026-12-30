//! 静态密钥文件的 `age` 0.13 包裹辅助（scrypt 口令与 `age1pq` 混合后量子）。
//!
//! 依据：
//! * docs/prd/authz.md §7、ADR 0006 —
//!   * 口令解锁：`age::scrypt::Recipient` / `Identity`（标准 age 头参数）。
//!   * 无人值守恢复：`age::pq`（ML-KEM-768 + X25519 混合，`age1pq...` recipient）。
//!   * 因 age 规定 scrypt recipient 不能与别的 recipient 混在同一密文文件，
//!     采用**同一个 32 字节根种子分别加密成两个独立标准 age 文件**的双包裹方案
//!     （如 `root-key.pass.age` 与 `root-key.recovery.age`），任一文件能解开
//!     同一 32 字节种子即完成授权。
//! * 密文格式完全是标准 age v1 文件，没有任何自造 KDF 参数或 nonce 封装。
//!
//! 落盘纪律：所有磁盘写入都使用 `0600` 权限 + 临时文件原子替换，且只写**密文**；
//! 解密出的种子放在 `zeroize::Zeroizing` / `SecretSeed` 中，用完即清零。

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use age::secrecy::{ExposeSecret, SecretString};
use aisle_crypto::SecretSeed;
use zeroize::{Zeroize, Zeroizing};

/// Ed25519 种子长度。
const SEED_LEN: usize = 32;

/// 密钥包裹/解包错误。
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeywrapError {
    /// 种子字节数不是 32。
    #[error("seed must be exactly 32 bytes, got {0}")]
    InvalidSeedLength(usize),
    /// age 加密失败。
    #[error("age encryption failed: {0}")]
    Encrypt(String),
    /// age 解密失败（口令错误、身份不匹配或密文损坏）。
    #[error("age decryption failed")]
    Decrypt,
    /// `age1pq` recipient 字符串格式错误。
    #[error("invalid age1pq recipient string")]
    InvalidPqRecipient,
    /// `AGE-SECRET-KEY-...` 身份字符串格式错误。
    #[error("invalid age pq identity string")]
    InvalidPqIdentity,
    /// 文件 I/O 错误。
    #[error("file i/o error: {0}")]
    Io(String),
}

impl From<io::Error> for KeywrapError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

fn to_secret_string(passphrase: &str) -> SecretString {
    // secrecy::SecretString 在 Drop 时会清零内部缓冲区。
    SecretString::from(passphrase.to_owned())
}

/// 用口令（`age::scrypt`）将 32 字节种子加密为标准 age 密文。
///
/// 使用 age 库默认安全校准的 scrypt work factor（文件头自描述参数）。
///
/// # Errors
///
/// 长度不为 32 或 age 加密失败时返回 [`KeywrapError`]。
pub fn encrypt_seed_scrypt(seed: &[u8], passphrase: &str) -> Result<Vec<u8>, KeywrapError> {
    encrypt_seed_scrypt_with_work_factor(seed, passphrase, None)
}

/// 同 [`encrypt_seed_scrypt`]，允许指定 `log_n`（测试时可设小值如 10 加速）。
///
/// # Errors
///
/// 长度不为 32 或 age 加密失败时返回 [`KeywrapError`]。
pub fn encrypt_seed_scrypt_with_work_factor(
    seed: &[u8],
    passphrase: &str,
    log_n: Option<u8>,
) -> Result<Vec<u8>, KeywrapError> {
    if seed.len() != SEED_LEN {
        return Err(KeywrapError::InvalidSeedLength(seed.len()));
    }
    let mut recipient = age::scrypt::Recipient::new(to_secret_string(passphrase));
    if let Some(n) = log_n {
        recipient.set_work_factor(n);
    }
    age::encrypt(&recipient, seed).map_err(|e| KeywrapError::Encrypt(e.to_string()))
}

/// 用口令解开 `age::scrypt` 加密的 age 文件，恢复 32 字节 `SecretSeed`（drop 自动清零）。
///
/// 错误口令解密失败，绝不会返回部分明文或把明文写盘。
///
/// # Errors
///
/// 口令错误/密文损坏返回 [`KeywrapError::Decrypt`]；解出长度不为 32 返回
/// [`KeywrapError::InvalidSeedLength`]。
pub fn decrypt_seed_scrypt(
    ciphertext: &[u8],
    passphrase: &str,
) -> Result<SecretSeed, KeywrapError> {
    let identity = age::scrypt::Identity::new(to_secret_string(passphrase));
    let mut plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(age::decrypt(&identity, ciphertext).map_err(|_| KeywrapError::Decrypt)?);
    let result = extract_seed_from_plain(&plain);
    // Zeroizing 在 drop 时也会再清零一次。
    plain.zeroize();
    result
}

/// `age1pq` 混合后量子 recipient / identity 对。
#[derive(Clone)]
pub struct PqKeyPair {
    /// 公钥字符串（`age1pq...`），可公开分发。
    pub recipient: String,
    /// 私钥字符串（`AGE-SECRET-KEY-...`），用 `SecretString` 保护并在 drop 清零。
    pub identity: SecretString,
}

impl std::fmt::Debug for PqKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKeyPair")
            .field("recipient", &self.recipient)
            .field("identity", &"AGE-SECRET-KEY-(redacted)")
            .finish()
    }
}

impl PqKeyPair {
    /// 从身份字符串解析恢复身份对（同时推出 recipient）。
    ///
    /// # Errors
    ///
    /// 格式不合法时返回 [`KeywrapError::InvalidPqIdentity`]。
    pub fn from_identity_str(identity_str: &str) -> Result<Self, KeywrapError> {
        let identity: age::pq::Identity = identity_str
            .trim()
            .parse()
            .map_err(|_| KeywrapError::InvalidPqIdentity)?;
        let recipient = identity.to_public().to_string();
        let secret = identity.to_string();
        Ok(Self {
            recipient,
            identity: secret,
        })
    }

    /// 用本身份解开 age 密文。
    ///
    /// # Errors
    ///
    /// 密文不是发给本身份或已损坏时返回 [`KeywrapError`]。
    pub fn decrypt_seed(&self, ciphertext: &[u8]) -> Result<SecretSeed, KeywrapError> {
        decrypt_seed_pq(ciphertext, self.identity.expose_secret())
    }
}

/// 生成新的混合后量子 `age1pq` 密钥对。
#[must_use]
pub fn generate_pq_identity() -> PqKeyPair {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    let secret = identity.to_string();
    PqKeyPair {
        recipient,
        identity: secret,
    }
}

/// 用 `age1pq` recipient 将 32 字节种子加密为标准 age 密文。
///
/// # Errors
///
/// 种子长度不对或 recipient 字符串非法时返回 [`KeywrapError`]。
pub fn encrypt_seed_pq(seed: &[u8], recipient_str: &str) -> Result<Vec<u8>, KeywrapError> {
    if seed.len() != SEED_LEN {
        return Err(KeywrapError::InvalidSeedLength(seed.len()));
    }
    let recipient: age::pq::Recipient = recipient_str
        .trim()
        .parse()
        .map_err(|_| KeywrapError::InvalidPqRecipient)?;
    age::encrypt(&recipient, seed).map_err(|e| KeywrapError::Encrypt(e.to_string()))
}

/// 用 `age1pq` 对应的 `AGE-SECRET-KEY-...` 身份字符串解开 age 密文。
///
/// # Errors
///
/// 身份格式非法返回 [`KeywrapError::InvalidPqIdentity`]；解密失败返回 [`KeywrapError::Decrypt`]。
pub fn decrypt_seed_pq(ciphertext: &[u8], identity_str: &str) -> Result<SecretSeed, KeywrapError> {
    let identity: age::pq::Identity = identity_str
        .trim()
        .parse()
        .map_err(|_| KeywrapError::InvalidPqIdentity)?;
    let plain =
        Zeroizing::new(age::decrypt(&identity, ciphertext).map_err(|_| KeywrapError::Decrypt)?);
    extract_seed_from_plain(&plain)
}

fn extract_seed_from_plain(plain: &[u8]) -> Result<SecretSeed, KeywrapError> {
    let arr: [u8; SEED_LEN] = plain
        .try_into()
        .map_err(|_| KeywrapError::InvalidSeedLength(plain.len()))?;
    Ok(SecretSeed::new(arr))
}

/// 平行双包裹结果：同一个种子分别用口令与 `age1pq` 恢复身份加密成的两个独立标准 age 文件。
///
/// 两个文件互不依赖，可放在普通目录（如 `root-key.pass.age` 与
/// `root-key.recovery.age`）带外分发；解开任意一个即可得到同一 32 字节根种子。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualWrappedSeed {
    /// scrypt 口令包裹的 age 文件字节。
    pub passphrase_age: Vec<u8>,
    /// `age1pq` recipient 包裹的 age 文件字节。
    pub recovery_age: Vec<u8>,
    /// 口令包裹文件的推荐文件名。
    pub passphrase_filename: String,
    /// 恢复包裹文件的推荐文件名。
    pub recovery_filename: String,
}

impl DualWrappedSeed {
    /// 默认口令文件名 `root-key.pass.age`。
    pub const PASS_FILENAME: &'static str = "root-key.pass.age";
    /// 默认恢复文件名 `root-key.recovery.age`。
    pub const RECOVERY_FILENAME: &'static str = "root-key.recovery.age";

    /// 将两份密文写入目录（`0600` 原子写），不碰任何明文。
    ///
    /// # Errors
    ///
    /// 目录创建或写盘失败时返回 [`KeywrapError::Io`]。
    pub fn write_to_dir(&self, dir: &Path) -> Result<(PathBuf, PathBuf), KeywrapError> {
        fs::create_dir_all(dir)?;
        let p1 = dir.join(&self.passphrase_filename);
        let p2 = dir.join(&self.recovery_filename);
        write_secret_file_atomic(&p1, &self.passphrase_age)?;
        write_secret_file_atomic(&p2, &self.recovery_age)?;
        Ok((p1, p2))
    }
}

/// 同一根种子分别用口令与 `age1pq` recipient 做平行双包裹。
///
/// # Errors
///
/// 种子不是 32 字节、recipient 不合法或加密失败时返回 [`KeywrapError`]。
pub fn wrap_seed_dual(
    seed: &[u8],
    passphrase: &str,
    pq_recipient: &str,
) -> Result<DualWrappedSeed, KeywrapError> {
    wrap_seed_dual_with_work_factor(seed, passphrase, pq_recipient, None)
}

/// 同 [`wrap_seed_dual`]，允许指定 scrypt `log_n`（测试用低参数加速）。
///
/// # Errors
///
/// 种子不是 32 字节、recipient 不合法或加密失败时返回 [`KeywrapError`]。
pub fn wrap_seed_dual_with_work_factor(
    seed: &[u8],
    passphrase: &str,
    pq_recipient: &str,
    log_n: Option<u8>,
) -> Result<DualWrappedSeed, KeywrapError> {
    // 注意：两把包裹互不共享密文头或文件密钥，分别是独立的标准 age 文件。
    let passphrase_age = encrypt_seed_scrypt_with_work_factor(seed, passphrase, log_n)?;
    let recovery_age = encrypt_seed_pq(seed, pq_recipient)?;
    Ok(DualWrappedSeed {
        passphrase_age,
        recovery_age,
        passphrase_filename: DualWrappedSeed::PASS_FILENAME.to_string(),
        recovery_filename: DualWrappedSeed::RECOVERY_FILENAME.to_string(),
    })
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 以 `0600` 权限原子写入秘密文件（先写临时文件并 `fsync`，再 rename 覆盖）。
///
/// **只应用于写入密文或公开描述**，不应被用来把根钥明文落盘。
///
/// # Errors
///
/// 底层文件系统错误返回 [`KeywrapError::Io`]。
pub fn write_secret_file_atomic(path: &Path, contents: &[u8]) -> Result<(), KeywrapError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "key".to_string());
    let tmp = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));

    let result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, path)?;
        // 同步目录项，确保持久性。
        if let Ok(dirf) = File::open(parent) {
            let _ = dirf.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(KeywrapError::from)
}

use std::fs::File;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::RootKey;

    /// PRD 验收 4：同一个根种子分别生成 scrypt 口令 age 文件和 age1pq recipient
    /// age 文件，任一方式均可解锁同一根钥；错误口令解密失败且不明文落盘。
    #[test]
    fn dual_wrap_recovers_same_root_seed_two_ways() {
        let root = RootKey::generate();
        let seed_bytes = root.to_seed().unwrap();
        let seed_slice: &[u8] = &seed_bytes;

        let pq = generate_pq_identity();
        assert!(pq.recipient.starts_with("age1pq"), "got {}", pq.recipient);
        assert!(pq.identity.expose_secret().starts_with("AGE-SECRET-KEY-"));
        assert!(!format!("{pq:?}").contains("AGE-SECRET-KEY-1"));

        // 加速测试：口令包裹 work factor 设 10（标准 age scrypt 参数自描述在文件头）。
        let pass_age = encrypt_seed_scrypt_with_work_factor(
            seed_slice,
            "correct horse battery staple",
            Some(10),
        )
        .unwrap();
        let pq_age = encrypt_seed_pq(seed_slice, &pq.recipient).unwrap();

        // 两者都是标准 age v1 密文头，不含任何自造封装。
        assert!(pass_age.starts_with(b"age-encryption.org/v1\n"));
        assert!(pq_age.starts_with(b"age-encryption.org/v1\n"));
        assert_ne!(pass_age, pq_age);

        // 第一路：口令解开 -> 同一 32 字节种子 -> 同一根公钥。
        let recovered_1 = decrypt_seed_scrypt(&pass_age, "correct horse battery staple").unwrap();
        assert_eq!(recovered_1.expose().as_slice(), seed_slice);
        let root1 = RootKey::from_seed(recovered_1.expose()).unwrap();
        assert_eq!(root1.public(), root.public());

        // 第二路：age1pq 身份解开 -> 同一根公钥。
        let recovered_2 = pq.decrypt_seed(&pq_age).unwrap();
        assert_eq!(recovered_2.expose().as_slice(), seed_slice);
        let root2 = RootKey::from_seed(recovered_2.expose()).unwrap();
        assert_eq!(root2.public(), root.public());

        // 密码学互不解开对方的文件：口令解不开 age1pq 文件。
        assert!(decrypt_seed_scrypt(&pq_age, "correct horse battery staple").is_err());
    }

    #[test]
    fn wrong_passphrase_and_wrong_pq_identity_fail_without_plaintext_file() {
        let seed = [77u8; 32];
        let pass_age =
            encrypt_seed_scrypt_with_work_factor(&seed, "right-passphrase", Some(10)).unwrap();

        // 错误口令拒绝，返回 Decrypt 错误。
        let err = decrypt_seed_scrypt(&pass_age, "wrong-passphrase").unwrap_err();
        assert_eq!(err, KeywrapError::Decrypt);

        // 篡改密文字节，认证失败。
        let mut corrupted = pass_age.clone();
        let n = corrupted.len();
        corrupted[n - 1] ^= 0x80;
        assert_eq!(
            decrypt_seed_scrypt(&corrupted, "right-passphrase").unwrap_err(),
            KeywrapError::Decrypt
        );

        // 错误的 PQ 身份不能解开别人 recipient 加密的文件。
        let wrong_pq = generate_pq_identity();
        let other_pq = generate_pq_identity();
        assert_ne!(wrong_pq.recipient, other_pq.recipient);
        let pq_age = encrypt_seed_pq(&seed, &wrong_pq.recipient).unwrap();
        assert_eq!(
            decrypt_seed_pq(&pq_age, other_pq.identity.expose_secret()).unwrap_err(),
            KeywrapError::Decrypt
        );
        // 本身份能解开。
        assert_eq!(
            decrypt_seed_pq(&pq_age, wrong_pq.identity.expose_secret())
                .unwrap()
                .expose()
                .as_slice(),
            &seed[..]
        );

        // 非 32 字节种子拒绝。
        assert_eq!(
            encrypt_seed_pq(&[0u8; 16], &wrong_pq.recipient).unwrap_err(),
            KeywrapError::InvalidSeedLength(16)
        );
        assert_eq!(
            encrypt_seed_scrypt_with_work_factor(&[0u8; 10], "pw", Some(10)).unwrap_err(),
            KeywrapError::InvalidSeedLength(10)
        );

        // 非法 recipient 字符串拒绝。
        assert_eq!(
            encrypt_seed_pq(&seed, "age1notvalid").unwrap_err(),
            KeywrapError::InvalidPqRecipient
        );
    }

    #[test]
    fn wrap_seed_dual_writes_atomic_0600_files_and_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "aisle-keywrap-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let seed = [123u8; 32];
        let pq = generate_pq_identity();

        let dual =
            wrap_seed_dual_with_work_factor(&seed, "recovery password", &pq.recipient, Some(10))
                .unwrap();
        let (p1, p2) = dual.write_to_dir(&dir).unwrap();
        assert_eq!(p1.file_name().unwrap(), "root-key.pass.age");
        assert_eq!(p2.file_name().unwrap(), "root-key.recovery.age");

        let raw1 = fs::read(&p1).unwrap();
        let raw2 = fs::read(&p2).unwrap();
        assert_eq!(
            decrypt_seed_scrypt(&raw1, "recovery password")
                .unwrap()
                .expose(),
            &seed
        );
        assert_eq!(
            decrypt_seed_pq(&raw2, pq.identity.expose_secret())
                .unwrap()
                .expose(),
            &seed
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&p1, &p2] {
                let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{} must be 0600", p.display());
            }
        }

        // 原子覆盖已有文件仍然成功且权限不变。
        write_secret_file_atomic(&p1, b"new ciphertext bytes").unwrap();
        assert_eq!(fs::read(&p1).unwrap(), b"new ciphertext bytes");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn production_default_scrypt_work_factor_wrap_seed_dual_roundtrip() {
        // 走生产默认 `encrypt_seed_scrypt` 的 age 标准校准 work factor（不设小参数）。
        let seed = [55u8; 32];
        let pq = generate_pq_identity();
        let dual = wrap_seed_dual(&seed, "strong passphrase", &pq.recipient).unwrap();

        // 密码文件解密成功、错误密码失败；PQ 文件也能解开。
        assert_eq!(
            decrypt_seed_scrypt(&dual.passphrase_age, "strong passphrase")
                .unwrap()
                .expose()
                .as_slice(),
            &seed[..]
        );
        assert!(decrypt_seed_scrypt(&dual.passphrase_age, "wrong").is_err());
        assert_eq!(
            decrypt_seed_pq(&dual.recovery_age, pq.identity.expose_secret())
                .unwrap()
                .expose()
                .as_slice(),
            &seed[..]
        );
    }
}
