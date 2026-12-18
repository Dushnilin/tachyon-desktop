use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use core_config::subscription::{is_stub_or_dummy_outbound, parse_subscription_payload_with_hwid};
use flate2::read::GzDecoder;
use hkdf::Hkdf;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::http::{HttpResponse, fetch_url};
use crate::vpn::{
    app_data_dir, build_subscription_servers_list, decode_balancer_uri, parse_node_uri,
};

pub const PROTOCOL_VERSION: u32 = 2;

pub const DELIVERY_HTTPS: &str = "https";
pub const DELIVERY_HTTPS_TG_FALLBACK: &str = "https_tg_fallback";
pub const DELIVERY_TG_ONLY: &str = "tg_only";

const POP_ENROLL_DOMAIN: &[u8] = b"tachyon-enroll-pop-v1\n";
const POP_POLL_DOMAIN: &[u8] = b"tachyon-poll-pop-v1\n";
const BUNDLE_SIG_DOMAIN: &[u8] = b"tachyon-bundle-sig-v1\n";
const BUNDLE_HKDF_INFO: &[u8] = b"tachyon-device-bundle-v1";
const OFFLINE_ACK_DOMAIN: &[u8] = b"tachyon-offline-ack-v1\n";

#[cfg(target_os = "windows")]
const DPAPI_MAGIC: &[u8] = b"TYDP1\0";
const MAX_BUNDLE_PLAIN_BYTES: usize = 32 * 1024 * 1024;
const PANEL_HTTP_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceIdentityKeys {
    pub sign_priv_pkcs8_pem: String,
    pub sign_pub_b64: String,
    pub enc_priv_b64: String,
    pub enc_pub_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EnrolledPanelSession {
    pub panel_url: String,
    pub panel_pub_key: String,
    pub panel_fp: String,
    pub bot_username: String,
    pub device_id: String,
    pub sub_id: String,
    pub device_name: String,
    pub delivery_mode: String,
    pub access_token: String,
    pub installed_version: u64,
    pub last_sync_at: i64,
    pub last_sync_channel: String,
    pub last_error: String,
    pub pending_offline_nonce: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceEnrollStore {
    pub keys: Option<DeviceIdentityKeys>,
    pub session: Option<EnrolledPanelSession>,
    pub last_bundle_id: String,
    pub sub_remark: String,
    pub pending_offline_request_id: String,
    pub pending_offline_user_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInviteOrEnrollUri {
    pub kind: String,
    pub v: u32,
    pub panel_url: String,
    pub bot_username: String,
    pub token: String,
    pub panel_pub_key: String,
    pub panel_fp: String,
    pub delivery_mode: String,
    pub expires_at: i64,
}

/// Clear authenticated metadata header for `TACHYON-BUNDLE-V1`.
/// Field order MUST remain identical to `tachyon-ui/src/device_auth.rs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedBundleHeader {
    pub v: u32,
    pub kind: String,
    pub bundle_id: String,
    pub panel_key_id: String,
    pub panel_fp: String,
    pub device_id: String,
    pub device_name: String,
    pub recipient_enc_pub_b64: String,
    pub recipient_sign_pub_b64: String,
    pub platform: String,
    pub sub_id: String,
    pub sub_remark: String,
    pub delivery_mode: String,
    pub profile_version: u64,
    pub issued_at: i64,
    pub bundle_expires_at: i64,
    pub sub_expires_at: i64,
    pub credentials_expires_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_nonce_b64: String,
    pub ephemeral_x25519_pub_b64: String,
    pub nonce_12_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TachyonEncryptedBundle {
    pub format: String,
    pub header: EncryptedBundleHeader,
    pub ciphertext_b64: String,
    pub panel_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineEnrollRequest {
    pub v: u32,
    pub kind: String,
    pub request_id: String,
    pub user_code: String,
    pub device_name: String,
    pub platform: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub app_version: String,
    pub sign_pub_b64: String,
    pub enc_pub_b64: String,
    pub nonce_b64: String,
    pub pop_sig_b64: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct BuiltOfflineEnrollRequest {
    pub request: OfflineEnrollRequest,
    pub uri: String,
    pub json_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineVersionAck {
    pub v: u32,
    pub kind: String,
    pub device_id: String,
    pub applied_version: u64,
    pub bundle_id: String,
    pub applied_at: i64,
    pub sig_b64: String,
}

#[derive(Debug, Clone)]
pub struct BuiltOfflineVersionAck {
    pub ack: OfflineVersionAck,
    pub uri: String,
    #[allow(dead_code)]
    pub json_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleRejectReason {
    InvalidFormat,
    UntrustedPanelFingerprint,
    InvalidSignature,
    WrongRecipient,
    NonceMismatch,
    BundleExpired,
    RollbackRejected,
    DecryptionFailed,
    CorruptPayload,
}

impl BundleRejectReason {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidFormat => "invalid_format",
            Self::UntrustedPanelFingerprint => "untrusted_panel_fingerprint",
            Self::InvalidSignature => "invalid_signature",
            Self::WrongRecipient => "wrong_recipient",
            Self::NonceMismatch => "nonce_mismatch",
            Self::BundleExpired => "bundle_expired",
            Self::RollbackRejected => "rollback_rejected",
            Self::DecryptionFailed => "decryption_failed",
            Self::CorruptPayload => "corrupt_payload",
        }
    }

    pub fn message(&self, is_en: bool) -> &'static str {
        if is_en {
            match self {
                Self::InvalidFormat => {
                    "Unsupported or corrupted bundle format (tachyon-bundle-v1 expected)"
                }
                Self::UntrustedPanelFingerprint => {
                    "Untrusted panel fingerprint or missing pinned panel key"
                }
                Self::InvalidSignature => "Bundle panel signature verification failed",
                Self::WrongRecipient => "This bundle is encrypted for another device",
                Self::NonceMismatch => "Offline enrollment nonce mismatch",
                Self::BundleExpired => "Encrypted bundle file has expired",
                Self::RollbackRejected => {
                    "Rollback rejected: bundle version is not newer than installed"
                }
                Self::DecryptionFailed => "Failed to decrypt bundle payload",
                Self::CorruptPayload => "Decrypted bundle payload is corrupted",
            }
        } else {
            match self {
                Self::InvalidFormat => "Некорректный формат файла (ожидался tachyon-bundle-v1)",
                Self::UntrustedPanelFingerprint => {
                    "Отпечаток панели не совпадает с доверенным или не задан"
                }
                Self::InvalidSignature => "Подпись панели не прошла проверку",
                Self::WrongRecipient => "Этот файл зашифрован для другого устройства",
                Self::NonceMismatch => "Одноразовый nonce офлайн-ответа не совпадает",
                Self::BundleExpired => "Срок действия зашифрованного файла истёк",
                Self::RollbackRejected => {
                    "Отклонён откат: версия профиля в файле не новее установленной"
                }
                Self::DecryptionFailed => "Не удалось расшифровать содержимое файла",
                Self::CorruptPayload => "Повреждена внутренняя структура профиля в файле",
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenedBundle {
    pub header: EncryptedBundleHeader,
    pub payload: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PanelInfoResponse {
    pub protocol_version: u32,
    pub panel_public_url: String,
    pub panel_key_id: String,
    pub panel_pub_key: String,
    pub panel_fp: String,
    pub bot_username: String,
    pub supported_delivery_modes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OnlineEnrollStartResult {
    pub request_id: String,
    pub user_code: String,
    pub nonce_b64: String,
    pub status: String,
    pub expires_at: i64,
    #[allow(dead_code)]
    pub poll_interval: u64,
    pub deep_link_tg: String,
    pub panel_fp: String,
    pub panel_pub_key: String,
}

#[derive(Debug, Clone)]
pub enum OnlineEnrollPollResult {
    Pending {
        status: String,
        #[allow(dead_code)]
        poll_interval: u64,
    },
    Completed {
        device_id: String,
        sub_id: String,
        access_token: String,
        delivery_mode: String,
        profile_version: u64,
        panel_pub_key: String,
        panel_fp: String,
    },
}

#[derive(Debug, Clone)]
pub enum FetchDeviceProfileResult {
    UpToDate,
    Profile {
        profile_version: u64,
        delivery_mode: String,
        bundle_id: String,
        sub_remark: String,
        payload: Value,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DeviceAckResponse {
    pub ok: bool,
    pub device_id: String,
    pub last_applied_version: u64,
    pub sync_state: String,
    pub update_queued: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ExtractedDeviceProfile {
    pub device_id: String,
    pub sub_id: String,
    pub profile_version: u64,
    pub credentials_version: u64,
    pub format: String,
    pub nodes: Vec<Value>,
    pub servers: Vec<Value>,
    pub route_rules: Vec<Value>,
    pub shared_credential_protocols: Vec<String>,
}

// ============================================================================
// Normalization & Utility Helpers
// ============================================================================

pub fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn normalize_delivery_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "https" | "https_only" => DELIVERY_HTTPS,
        "tg_only" | "telegram_only" | "telegram" => DELIVERY_TG_ONLY,
        _ => DELIVERY_HTTPS_TG_FALLBACK,
    }
}

pub fn delivery_mode_label(mode: &str, is_en: bool) -> &'static str {
    match (normalize_delivery_mode(mode), is_en) {
        (DELIVERY_HTTPS, true) => "HTTPS only",
        (DELIVERY_HTTPS, false) => "Только HTTPS",
        (DELIVERY_TG_ONLY, true) => "Telegram only",
        (DELIVERY_TG_ONLY, false) => "Только Telegram",
        (_, true) => "HTTPS + Telegram fallback",
        (_, false) => "HTTPS + резерв Telegram",
    }
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn current_platform_slug() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

pub fn default_device_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Tachyon Desktop".to_string());
    let cleaned: String = raw.trim().chars().take(80).collect();
    if cleaned.is_empty() {
        "Tachyon Desktop".to_string()
    } else {
        cleaned
    }
}

pub fn format_user_code(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 6 {
        format!("{} {}", &digits[..3], &digits[3..])
    } else {
        digits
    }
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| format!("Ошибка генератора случайных чисел: {e}"))?;
    Ok(buf)
}

fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("Ошибка генератора случайных чисел: {e}"))?;
    Ok(bytes_to_lower_hex(&buf))
}

pub fn compute_panel_fingerprint(spki_der: &[u8]) -> (String, String) {
    let hash = Sha256::digest(spki_der);
    let hex_all = bytes_to_lower_hex(&hash);
    let key_id = hex_all[..16].to_string();
    let up = hex_all.to_ascii_uppercase();
    let fp = format!(
        "TP-{}-{}-{}-{}",
        &up[0..4],
        &up[4..8],
        &up[8..12],
        &up[12..16]
    );
    (key_id, fp)
}

pub fn parse_p256_verifying_key_b64(spki_b64: &str) -> Result<(VerifyingKey, Vec<u8>), String> {
    let der = B64_URL
        .decode(spki_b64.trim())
        .or_else(|_| B64_STD.decode(spki_b64.trim()))
        .map_err(|e| format!("Некорректная кодировка ключа P-256: {e}"))?;
    let vk = VerifyingKey::from_public_key_der(&der)
        .map_err(|e| format!("Некорректный SPKI DER ключ P-256: {e}"))?;
    Ok((vk, der))
}

pub fn parse_x25519_public_key_b64(pub_b64: &str) -> Result<[u8; 32], String> {
    let raw = B64_URL
        .decode(pub_b64.trim())
        .or_else(|_| B64_STD.decode(pub_b64.trim()))
        .map_err(|e| format!("Некорректная кодировка ключа X25519: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "Длина ключа X25519 должна быть 32 байта, получено {}",
            raw.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    if arr.iter().all(|&b| b == 0) {
        return Err("Нулевой ключ X25519 недопустим".to_string());
    }
    Ok(arr)
}

#[allow(dead_code)]
pub fn compute_key_thumbprint(spki_b64: &str) -> Result<String, String> {
    let (_vk, der) = parse_p256_verifying_key_b64(spki_b64)?;
    Ok(B64_URL.encode(Sha256::digest(&der)))
}

// ============================================================================
// Device Keys & OS-Protected Secure Storage
// ============================================================================

pub fn generate_device_identity_keys() -> Result<DeviceIdentityKeys, String> {
    let sign_sk = loop {
        let sk_bytes = random_bytes::<32>()?;
        if let Ok(sk) = SigningKey::from_slice(&sk_bytes) {
            break sk;
        }
    };
    let sign_priv_pkcs8_pem = sign_sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("Ошибка кодирования P-256 PKCS#8: {e}"))?
        .to_string();
    let spki_der = sign_sk
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| format!("Ошибка кодирования P-256 SPKI: {e}"))?;
    let sign_pub_b64 = B64_URL.encode(spki_der.as_bytes());

    let (enc_priv_bytes, enc_pub_bytes) = loop {
        let sk_bytes = random_bytes::<32>()?;
        if sk_bytes.iter().all(|&b| b == 0) {
            continue;
        }
        let secret = X25519StaticSecret::from(sk_bytes);
        let public = X25519PublicKey::from(&secret);
        let pb = *public.as_bytes();
        if pb.iter().all(|&b| b == 0) {
            continue;
        }
        break (sk_bytes, pb);
    };

    Ok(DeviceIdentityKeys {
        sign_priv_pkcs8_pem,
        sign_pub_b64,
        enc_priv_b64: B64_URL.encode(enc_priv_bytes),
        enc_pub_b64: B64_URL.encode(enc_pub_bytes),
    })
}

fn validate_device_identity_keys(keys: &DeviceIdentityKeys) -> bool {
    if SigningKey::from_pkcs8_pem(keys.sign_priv_pkcs8_pem.trim()).is_err() {
        return false;
    }
    if parse_p256_verifying_key_b64(&keys.sign_pub_b64).is_err() {
        return false;
    }
    let Ok(priv_raw) = B64_URL.decode(keys.enc_priv_b64.trim()) else {
        return false;
    };
    if priv_raw.len() != 32 || priv_raw.iter().all(|&b| b == 0) {
        return false;
    }
    parse_x25519_public_key_b64(&keys.enc_pub_b64).is_ok()
}

pub fn ensure_device_identity_keys(
    store: &mut DeviceEnrollStore,
) -> Result<DeviceIdentityKeys, String> {
    if let Some(ref existing) = store.keys
        && validate_device_identity_keys(existing)
    {
        return Ok(existing.clone());
    }
    let fresh = generate_device_identity_keys()?;
    store.keys = Some(fresh.clone());
    Ok(fresh)
}

fn signing_key_from_identity(keys: &DeviceIdentityKeys) -> Result<SigningKey, String> {
    SigningKey::from_pkcs8_pem(keys.sign_priv_pkcs8_pem.trim())
        .map_err(|e| format!("Некорректный закрытый ключ устройства: {e}"))
}

fn x25519_priv_from_identity(keys: &DeviceIdentityKeys) -> Result<[u8; 32], String> {
    let raw = B64_URL
        .decode(keys.enc_priv_b64.trim())
        .or_else(|_| B64_STD.decode(keys.enc_priv_b64.trim()))
        .map_err(|e| format!("Некорректный ключ X25519 устройства: {e}"))?;
    if raw.len() != 32 {
        return Err("Некорректная длина закрытого ключа X25519".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    if arr.iter().all(|&b| b == 0) {
        return Err("Нулевой закрытый ключ X25519".to_string());
    }
    Ok(arr)
}

#[cfg(target_os = "windows")]
fn protect_store_bytes(plain: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let len_u32 =
        u32::try_from(plain.len()).map_err(|_| "Данные слишком велики для DPAPI".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: len_u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!(
            "Ошибка DPAPI CryptProtectData: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let mut out = Vec::with_capacity(DPAPI_MAGIC.len() + slice.len());
    out.extend_from_slice(DPAPI_MAGIC);
    out.extend_from_slice(slice);
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn unprotect_store_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let payload = raw.strip_prefix(DPAPI_MAGIC).unwrap_or(raw);
    let len_u32 =
        u32::try_from(payload.len()).map_err(|_| "Файл DPAPI слишком велик".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: len_u32,
        pbData: payload.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!(
            "Ошибка DPAPI CryptUnprotectData: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(not(target_os = "windows"))]
fn protect_store_bytes(plain: &[u8]) -> Result<Vec<u8>, String> {
    Ok(plain.to_vec())
}

#[cfg(not(target_os = "windows"))]
fn unprotect_store_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    Ok(raw.to_vec())
}

pub fn device_enroll_store_path() -> PathBuf {
    app_data_dir().join("device_enroll.dat")
}

pub fn load_device_enroll_store_from(path: &Path) -> Result<DeviceEnrollStore, String> {
    if !path.exists() {
        return Ok(DeviceEnrollStore::default());
    }
    let raw =
        fs::read(path).map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
    if raw.is_empty() {
        return Ok(DeviceEnrollStore::default());
    }
    let plain = unprotect_store_bytes(&raw)?;
    serde_json::from_slice::<DeviceEnrollStore>(&plain)
        .map_err(|e| format!("Некорректный формат device_enroll.dat: {e}"))
}

pub fn save_device_enroll_store_to(path: &Path, store: &DeviceEnrollStore) -> Result<(), String> {
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать каталог ключей: {e}"))?;
    }
    let json_bytes =
        serde_json::to_vec(store).map_err(|e| format!("Ошибка сериализации ключей: {e}"))?;
    let protected = protect_store_bytes(&json_bytes)?;
    let tmp_path = path.with_extension("dat.tmp");

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("Не удалось открыть временный файл ключей: {e}"))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| format!("Не удалось открыть временный файл ключей: {e}"))?;

    if let Err(e) = file.write_all(&protected).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Ошибка записи файла ключей: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        if fs::copy(&tmp_path, path).is_ok() {
            let _ = fs::remove_file(&tmp_path);
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Не удалось сохранить файл ключей: {e}"));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub fn load_device_enroll_store() -> DeviceEnrollStore {
    let path = device_enroll_store_path();
    load_device_enroll_store_from(&path).unwrap_or_default()
}

pub fn save_device_enroll_store(store: &DeviceEnrollStore) -> Result<(), String> {
    let path = device_enroll_store_path();
    save_device_enroll_store_to(&path, store)
}

pub fn load_or_init_keys_and_store() -> Result<(DeviceEnrollStore, DeviceIdentityKeys), String> {
    let mut store = load_device_enroll_store();
    let had_keys = store
        .keys
        .as_ref()
        .is_some_and(validate_device_identity_keys);
    let keys = ensure_device_identity_keys(&mut store)?;
    if !had_keys {
        save_device_enroll_store(&store)?;
    }
    Ok((store, keys))
}

// ============================================================================
// Wire Protocol Primitives (PoP, DPoP, URIs, Offline Requests & Acks, Bundles)
// ============================================================================

pub fn is_invite_or_enroll_uri(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    low.starts_with("tachyon://invite/")
        || low.starts_with("tachyon://invite?")
        || low.starts_with("tachyon://enroll/")
        || low.starts_with("tachyon://enroll?")
}

pub fn is_encrypted_bundle_json(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("format")
                .and_then(Value::as_str)
                .map(|s| s == "tachyon-bundle-v1")
        })
        .unwrap_or(false)
}

pub fn parse_invite_or_enroll_uri(raw: &str) -> Result<ParsedInviteOrEnrollUri, String> {
    let trimmed = raw.trim();
    let (expected_kind, rest) = if let Some(r) = trimmed
        .strip_prefix("tachyon://invite/")
        .or_else(|| trimmed.strip_prefix("tachyon://invite?"))
    {
        ("invite", r)
    } else if let Some(r) = trimmed
        .strip_prefix("tachyon://enroll/")
        .or_else(|| trimmed.strip_prefix("tachyon://enroll?"))
    {
        ("enroll", r)
    } else {
        return Err(
            "Ожидалась ссылка формата tachyon://invite/... или tachyon://enroll/...".to_string(),
        );
    };

    let clean_b64 = rest.split(['#', '?']).next().unwrap_or(rest).trim();
    if clean_b64.is_empty() {
        return Err("Пустая полезная нагрузка ссылки привязки".to_string());
    }
    let bytes = B64_URL
        .decode(clean_b64)
        .or_else(|_| B64_STD.decode(clean_b64))
        .map_err(|e| format!("Некорректный base64url в ссылке привязки: {e}"))?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Некорректный JSON в ссылке привязки: {e}"))?;

    let v = val.get("v").and_then(Value::as_u64).unwrap_or(0) as u32;
    if v != PROTOCOL_VERSION {
        return Err(format!("Неподдерживаемая версия протокола ссылки: {v}"));
    }

    let doc_type = val
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or(expected_kind)
        .trim()
        .to_ascii_lowercase();
    if doc_type != "invite" && doc_type != "enroll" {
        return Err(format!("Неизвестный тип ссылки привязки: {doc_type}"));
    }

    let panel_url = val
        .get("panel_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let bot_username = val
        .get("bot_username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_start_matches('@')
        .to_string();
    let token = val
        .get("invite_token")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| val.get("token").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let panel_pub_key = val
        .get("panel_pub_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let panel_fp = val
        .get("panel_fp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let delivery_mode = normalize_delivery_mode(
        val.get("delivery_mode")
            .and_then(Value::as_str)
            .unwrap_or(DELIVERY_HTTPS_TG_FALLBACK),
    )
    .to_string();
    let expires_at = val.get("expires_at").and_then(Value::as_i64).unwrap_or(0);

    if !panel_pub_key.is_empty() && !panel_fp.is_empty() {
        let (_vk, der) = parse_p256_verifying_key_b64(&panel_pub_key)?;
        let (_kid, computed_fp) = compute_panel_fingerprint(&der);
        if !constant_time_eq(&computed_fp, &panel_fp) {
            return Err(
                "Отпечаток ключа панели в ссылке не совпадает с открытым ключом".to_string(),
            );
        }
    }

    Ok(ParsedInviteOrEnrollUri {
        kind: doc_type,
        v,
        panel_url,
        bot_username,
        token,
        panel_pub_key,
        panel_fp,
        delivery_mode,
        expires_at,
    })
}

fn canonical_enroll_pop_bytes(
    nonce_b64: &str,
    enc_pub_b64: &str,
    platform: &str,
    device_name: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(POP_ENROLL_DOMAIN);
    buf.extend_from_slice(nonce_b64.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(enc_pub_b64.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(platform.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(device_name.trim().as_bytes());
    buf
}

fn canonical_poll_pop_bytes(request_id: &str, nonce_b64: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(POP_POLL_DOMAIN);
    buf.extend_from_slice(request_id.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(nonce_b64.trim().as_bytes());
    buf
}

fn canonical_offline_ack_bytes(
    device_id: &str,
    applied_version: u64,
    bundle_id: &str,
    applied_at: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(OFFLINE_ACK_DOMAIN);
    buf.extend_from_slice(device_id.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(applied_version.to_string().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(bundle_id.trim().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(applied_at.to_string().as_bytes());
    buf
}

pub fn sign_enroll_pop(
    keys: &DeviceIdentityKeys,
    nonce_b64: &str,
    platform: &str,
    device_name: &str,
) -> Result<String, String> {
    let sk = signing_key_from_identity(keys)?;
    let msg = canonical_enroll_pop_bytes(nonce_b64, &keys.enc_pub_b64, platform, device_name);
    let sig: Signature = sk.sign(&msg);
    Ok(B64_URL.encode(sig.to_bytes()))
}

pub fn sign_poll_pop(
    keys: &DeviceIdentityKeys,
    request_id: &str,
    nonce_b64: &str,
) -> Result<String, String> {
    let sk = signing_key_from_identity(keys)?;
    let msg = canonical_poll_pop_bytes(request_id, nonce_b64);
    let sig: Signature = sk.sign(&msg);
    Ok(B64_URL.encode(sig.to_bytes()))
}

pub fn build_dpop_proof(
    keys: &DeviceIdentityKeys,
    htm: &str,
    htu: &str,
    access_token: &str,
    now: i64,
) -> Result<String, String> {
    let sk = signing_key_from_identity(keys)?;
    let hdr_bytes = serde_json::to_vec(&json!({
        "typ": "dpop+jwt",
        "alg": "ES256"
    }))
    .map_err(|e| format!("Ошибка сериализации заголовка DPoP: {e}"))?;
    let hdr_b64 = B64_URL.encode(&hdr_bytes);
    let ath = B64_URL.encode(Sha256::digest(access_token.trim().as_bytes()));
    let jti = random_hex(16)?;
    let body_bytes = serde_json::to_vec(&json!({
        "htm": htm,
        "htu": htu,
        "iat": now,
        "jti": jti,
        "ath": ath
    }))
    .map_err(|e| format!("Ошибка сериализации тела DPoP: {e}"))?;
    let body_b64 = B64_URL.encode(&body_bytes);
    let signing_input = format!("{hdr_b64}.{body_b64}");
    let sig: Signature = sk.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        B64_URL.encode(sig.to_bytes())
    ))
}

pub fn build_offline_enroll_request(
    keys: &DeviceIdentityKeys,
    device_name: &str,
    now: i64,
) -> Result<BuiltOfflineEnrollRequest, String> {
    let clean_name: String = device_name.trim().chars().take(80).collect();
    if clean_name.is_empty() {
        return Err("Укажите имя устройства (1..80 символов)".to_string());
    }
    let platform = current_platform_slug().to_string();
    let request_id = format!("off_req_{}", random_hex(6)?);
    let rand_code = random_bytes::<4>()?;
    let code_num = u32::from_be_bytes(rand_code) % 900_000 + 100_000;
    let user_code = format!("{code_num:06}");
    let nonce_bytes = random_bytes::<24>()?;
    let nonce_b64 = B64_URL.encode(nonce_bytes);
    let pop_sig_b64 = sign_enroll_pop(keys, &nonce_b64, &platform, &clean_name)?;

    let request = OfflineEnrollRequest {
        v: 1,
        kind: "offline_enroll_request".to_string(),
        request_id,
        user_code,
        device_name: clean_name,
        platform,
        app_name: "Tachyon Desktop".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        sign_pub_b64: keys.sign_pub_b64.clone(),
        enc_pub_b64: keys.enc_pub_b64.clone(),
        nonce_b64,
        pop_sig_b64,
        created_at: now,
    };

    let json_bytes = serde_json::to_vec(&request)
        .map_err(|e| format!("Ошибка сериализации офлайн-запроса: {e}"))?;
    let json_text = serde_json::to_string_pretty(&request)
        .map_err(|e| format!("Ошибка форматирования офлайн-запроса: {e}"))?;
    let uri = format!("tachyon://enroll-req/{}", B64_URL.encode(&json_bytes));
    Ok(BuiltOfflineEnrollRequest {
        request,
        uri,
        json_text,
    })
}

pub fn build_offline_version_ack(
    keys: &DeviceIdentityKeys,
    device_id: &str,
    applied_version: u64,
    bundle_id: &str,
    applied_at: i64,
) -> Result<BuiltOfflineVersionAck, String> {
    let clean_dev = device_id.trim();
    if clean_dev.is_empty() {
        return Err("Устройство ещё не привязано".to_string());
    }
    let clean_bundle = bundle_id.trim();
    let sk = signing_key_from_identity(keys)?;
    let msg = canonical_offline_ack_bytes(clean_dev, applied_version, clean_bundle, applied_at);
    let sig: Signature = sk.sign(&msg);
    let ack = OfflineVersionAck {
        v: 1,
        kind: "offline_version_ack".to_string(),
        device_id: clean_dev.to_string(),
        applied_version,
        bundle_id: clean_bundle.to_string(),
        applied_at,
        sig_b64: B64_URL.encode(sig.to_bytes()),
    };
    let json_bytes =
        serde_json::to_vec(&ack).map_err(|e| format!("Ошибка сериализации квитанции: {e}"))?;
    let json_text = serde_json::to_string_pretty(&ack)
        .map_err(|e| format!("Ошибка форматирования квитанции: {e}"))?;
    let uri = format!("tachyon://ack/{}", B64_URL.encode(&json_bytes));
    Ok(BuiltOfflineVersionAck {
        ack,
        uri,
        json_text,
    })
}

fn bundle_sig_input(header_bytes: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(BUNDLE_SIG_DOMAIN.len() + header_bytes.len() + 1 + ciphertext.len());
    msg.extend_from_slice(BUNDLE_SIG_DOMAIN);
    msg.extend_from_slice(header_bytes);
    msg.push(b'\n');
    msg.extend_from_slice(ciphertext);
    msg
}

fn derive_bundle_key(shared_secret: &[u8; 32], header_bytes: &[u8]) -> Result<[u8; 32], String> {
    let salt = Sha256::digest(header_bytes);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(BUNDLE_HKDF_INFO, &mut key)
        .map_err(|_| "Ошибка HKDF-расширения ключа".to_string())?;
    Ok(key)
}

pub fn open_encrypted_bundle(
    bundle: &TachyonEncryptedBundle,
    keys: &DeviceIdentityKeys,
    trusted_panel_pub_b64: &str,
    expected_panel_fp: &str,
    installed_version: u64,
    expected_request_nonce: Option<&str>,
    now: i64,
) -> Result<OpenedBundle, BundleRejectReason> {
    if bundle.format != "tachyon-bundle-v1" || bundle.header.v != 1 {
        return Err(BundleRejectReason::InvalidFormat);
    }

    let exp_fp = expected_panel_fp.trim();
    if trusted_panel_pub_b64.trim().is_empty() || exp_fp.is_empty() {
        return Err(BundleRejectReason::UntrustedPanelFingerprint);
    }
    let (panel_vk, panel_spki_der) = parse_p256_verifying_key_b64(trusted_panel_pub_b64)
        .map_err(|_| BundleRejectReason::UntrustedPanelFingerprint)?;
    let (_kid, computed_fp) = compute_panel_fingerprint(&panel_spki_der);
    if !constant_time_eq(&computed_fp, exp_fp) || !constant_time_eq(&bundle.header.panel_fp, exp_fp)
    {
        return Err(BundleRejectReason::UntrustedPanelFingerprint);
    }

    let header_bytes =
        serde_json::to_vec(&bundle.header).map_err(|_| BundleRejectReason::InvalidFormat)?;
    let ciphertext = B64_URL
        .decode(bundle.ciphertext_b64.trim())
        .map_err(|_| BundleRejectReason::InvalidFormat)?;
    let sig_raw = B64_URL
        .decode(bundle.panel_sig_b64.trim())
        .map_err(|_| BundleRejectReason::InvalidSignature)?;
    let sig = Signature::from_slice(&sig_raw).map_err(|_| BundleRejectReason::InvalidSignature)?;
    let sig_input = bundle_sig_input(&header_bytes, &ciphertext);
    panel_vk
        .verify(&sig_input, &sig)
        .map_err(|_| BundleRejectReason::InvalidSignature)?;

    let local_priv_bytes =
        x25519_priv_from_identity(keys).map_err(|_| BundleRejectReason::WrongRecipient)?;
    let local_secret = X25519StaticSecret::from(local_priv_bytes);
    let local_enc_pub_b64 = B64_URL.encode(X25519PublicKey::from(&local_secret).as_bytes());
    if !constant_time_eq(&bundle.header.recipient_enc_pub_b64, &local_enc_pub_b64)
        || !constant_time_eq(
            &bundle.header.recipient_sign_pub_b64,
            keys.sign_pub_b64.trim(),
        )
    {
        return Err(BundleRejectReason::WrongRecipient);
    }

    if let Some(exp_nonce) = expected_request_nonce
        && !constant_time_eq(&bundle.header.request_nonce_b64, exp_nonce.trim())
    {
        return Err(BundleRejectReason::NonceMismatch);
    }

    if bundle.header.bundle_expires_at > 0 && now >= bundle.header.bundle_expires_at {
        return Err(BundleRejectReason::BundleExpired);
    }

    if bundle.header.profile_version <= installed_version {
        return Err(BundleRejectReason::RollbackRejected);
    }

    let eph_pub_bytes = parse_x25519_public_key_b64(&bundle.header.ephemeral_x25519_pub_b64)
        .map_err(|_| BundleRejectReason::DecryptionFailed)?;
    let nonce_raw = B64_URL
        .decode(bundle.header.nonce_12_b64.trim())
        .map_err(|_| BundleRejectReason::DecryptionFailed)?;
    if nonce_raw.len() != 12 {
        return Err(BundleRejectReason::DecryptionFailed);
    }

    let shared = local_secret.diffie_hellman(&X25519PublicKey::from(eph_pub_bytes));
    let aead_key = derive_bundle_key(shared.as_bytes(), &header_bytes)
        .map_err(|_| BundleRejectReason::DecryptionFailed)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&aead_key)
        .map_err(|_| BundleRejectReason::DecryptionFailed)?;
    let compressed = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: &ciphertext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| BundleRejectReason::DecryptionFailed)?;

    let mut dec =
        GzDecoder::new(&compressed[..]).take((MAX_BUNDLE_PLAIN_BYTES as u64).saturating_add(1));
    let mut plain = Vec::new();
    dec.read_to_end(&mut plain)
        .map_err(|_| BundleRejectReason::CorruptPayload)?;
    if plain.len() > MAX_BUNDLE_PLAIN_BYTES {
        return Err(BundleRejectReason::CorruptPayload);
    }
    let payload: Value =
        serde_json::from_slice(&plain).map_err(|_| BundleRejectReason::CorruptPayload)?;

    Ok(OpenedBundle {
        header: bundle.header.clone(),
        payload,
    })
}

// ============================================================================
// Profile Validation & Node/Routing Extraction (LKG Safe)
// ============================================================================

pub fn extract_nodes_and_routing_from_device_profile(
    payload: &Value,
) -> Result<ExtractedDeviceProfile, String> {
    let schema_ver = payload.get("schema_version").and_then(Value::as_u64);
    if schema_ver != Some(2) {
        return Err(format!(
            "Неподдерживаемая схема профиля устройства: {:?} (ожидалась schema_version == 2)",
            schema_ver
        ));
    }

    let device_id = payload
        .get("device_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let sub_id = payload
        .get("sub_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let profile_version = payload
        .get("profile_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let credentials_version = payload
        .get("credentials_version")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let format_name = payload
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("tachyon")
        .trim()
        .to_string();
    let shared_credential_protocols: Vec<String> = payload
        .get("shared_credential_protocols")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut route_rules = Vec::new();
    let mut parsed_nodes: Vec<Value> = Vec::new();
    let mut servers: Vec<Value> = Vec::new();

    if let Some(cfg) = payload.get("config")
        && cfg.is_object()
    {
        if let Some(rules) = cfg
            .get("route")
            .and_then(|r| r.get("rules"))
            .and_then(Value::as_array)
        {
            route_rules = rules.clone();
        }
        if let Ok(cfg_str) = serde_json::to_string(cfg)
            && let Ok(nodes) = parse_subscription_payload_with_hwid(&cfg_str, None, None)
        {
            let filtered: Vec<Value> = nodes
                .into_iter()
                .filter(|n| !is_stub_or_dummy_outbound(n))
                .collect();
            let built = build_subscription_servers_list(&filtered, "Подписка");
            if !built.is_empty() {
                parsed_nodes = filtered;
                servers = built;
            }
        }
    }

    if servers.is_empty()
        && let Some(uris_arr) = payload.get("uris").and_then(Value::as_array)
    {
        let joined: Vec<&str> = uris_arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            let text = joined.join("\n");
            if let Ok(nodes) = parse_subscription_payload_with_hwid(&text, None, None) {
                let filtered: Vec<Value> = nodes
                    .into_iter()
                    .filter(|n| !is_stub_or_dummy_outbound(n))
                    .collect();
                let built = build_subscription_servers_list(&filtered, "Подписка");
                if !built.is_empty() {
                    parsed_nodes = filtered;
                    servers = built;
                }
            }
        }
    }

    if servers.is_empty() {
        return Err(
            "В профиле устройства отсутствуют поддерживаемые или корректные узлы".to_string(),
        );
    }

    // Validate every generated server entry can be parsed cleanly before mutating app state.
    let mut valid_servers = Vec::with_capacity(servers.len());
    for srv in servers {
        let Some(vless) = srv.get("vless").and_then(Value::as_str) else {
            continue;
        };
        let is_bal = srv
            .get("isBalancer")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ok = if is_bal {
            decode_balancer_uri(vless).is_some()
        } else {
            parse_node_uri(vless).is_ok()
        };
        if ok {
            valid_servers.push(srv);
        }
    }

    if valid_servers.is_empty() {
        return Err(
            "Ни один узел из профиля устройства не прошёл проверку конфигурации".to_string(),
        );
    }

    Ok(ExtractedDeviceProfile {
        device_id,
        sub_id,
        profile_version,
        credentials_version,
        format: format_name,
        nodes: parsed_nodes,
        servers: valid_servers,
        route_rules,
        shared_credential_protocols,
    })
}

// ============================================================================
// HTTP Client Operations (Panel API)
// ============================================================================

async fn panel_http_request(
    url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_port: Option<u16>,
) -> Result<HttpResponse, String> {
    let timeout = Duration::from_secs(PANEL_HTTP_TIMEOUT_SECS);
    match fetch_url(url, method, extra_headers, body, proxy_port, timeout).await {
        Ok(resp) => Ok(resp),
        Err(first_err) => {
            if proxy_port.is_some() {
                fetch_url(url, method, extra_headers, body, None, timeout)
                    .await
                    .map_err(|second_err| {
                        format!(
                            "Не удалось подключиться к панели ({first_err}; прямо: {second_err})"
                        )
                    })
            } else {
                Err(format!("Не удалось подключиться к панели: {first_err}"))
            }
        }
    }
}

fn extract_http_error(resp: &HttpResponse) -> String {
    let raw_text = resp.text();
    if let Ok(val) = serde_json::from_str::<Value>(&raw_text)
        && let Some(err) = val.get("error").and_then(Value::as_str)
        && !err.trim().is_empty()
    {
        return format!("{} (HTTP {})", err.trim(), resp.status);
    }
    format!("Ошибка сервера: HTTP {}", resp.status)
}

pub async fn fetch_panel_info(
    panel_url: &str,
    proxy_port: Option<u16>,
) -> Result<PanelInfoResponse, String> {
    let base = panel_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("Укажите адрес панели".to_string());
    }
    let url = format!("{base}/api/device/info");
    let resp = panel_http_request(&url, "GET", &[], None, proxy_port).await?;
    if !(200..=299).contains(&resp.status) {
        return Err(extract_http_error(&resp));
    }
    let info: PanelInfoResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("Некорректный ответ /api/device/info: {e}"))?;
    if info.protocol_version != PROTOCOL_VERSION {
        return Err(format!(
            "Неподдерживаемая версия протокола панели: {}",
            info.protocol_version
        ));
    }
    if !info.panel_pub_key.trim().is_empty() && !info.panel_fp.trim().is_empty() {
        let (_vk, der) = parse_p256_verifying_key_b64(&info.panel_pub_key)?;
        let (_kid, computed_fp) = compute_panel_fingerprint(&der);
        if !constant_time_eq(&computed_fp, info.panel_fp.trim()) {
            return Err("Отпечаток ключа панели не совпадает с открытым ключом".to_string());
        }
    }
    Ok(info)
}

pub async fn start_online_enrollment(
    panel_url: &str,
    keys: &DeviceIdentityKeys,
    device_name: &str,
    invite_token: Option<&str>,
    proxy_port: Option<u16>,
) -> Result<OnlineEnrollStartResult, String> {
    let base = panel_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("Укажите адрес панели".to_string());
    }
    let clean_name: String = device_name.trim().chars().take(80).collect();
    if clean_name.is_empty() {
        return Err("Укажите имя устройства (1..80 символов)".to_string());
    }
    let platform = current_platform_slug();
    let nonce_bytes = random_bytes::<24>()?;
    let nonce_b64 = B64_URL.encode(nonce_bytes);
    let pop_sig_b64 = sign_enroll_pop(keys, &nonce_b64, platform, &clean_name)?;

    let mut req_obj = json!({
        "device_name": clean_name,
        "platform": platform,
        "app_name": "Tachyon Desktop",
        "app_version": env!("CARGO_PKG_VERSION"),
        "sign_pub_b64": keys.sign_pub_b64,
        "enc_pub_b64": keys.enc_pub_b64,
        "nonce_b64": nonce_b64,
        "pop_sig_b64": pop_sig_b64,
    });
    if let Some(tok) = invite_token.map(str::trim).filter(|s| !s.is_empty())
        && let Some(obj) = req_obj.as_object_mut()
    {
        obj.insert("invite_token".to_string(), Value::String(tok.to_string()));
    }

    let body = serde_json::to_vec(&req_obj)
        .map_err(|e| format!("Ошибка сериализации запроса привязки: {e}"))?;
    let url = format!("{base}/api/device/enroll/start");
    let resp = panel_http_request(
        &url,
        "POST",
        &[("Content-Type", "application/json")],
        Some(&body),
        proxy_port,
    )
    .await?;
    if !(200..=299).contains(&resp.status) {
        return Err(extract_http_error(&resp));
    }

    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("Некорректный ответ /api/device/enroll/start: {e}"))?;
    let request_id = val
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let user_code = val
        .get("user_code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if request_id.is_empty() || user_code.is_empty() {
        return Err("Панель не вернула request_id или user_code".to_string());
    }
    let status = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending")
        .trim()
        .to_string();
    let expires_at = val.get("expires_at").and_then(Value::as_i64).unwrap_or(0);
    let poll_interval = val
        .get("poll_interval")
        .and_then(Value::as_u64)
        .unwrap_or(3)
        .clamp(1, 30);
    let deep_link_tg = val
        .get("deep_link_tg")
        .or_else(|| val.get("tg_deep_link"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let panel_fp = val
        .get("panel_fp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let panel_pub_key = val
        .get("panel_pub_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    Ok(OnlineEnrollStartResult {
        request_id,
        user_code: format_user_code(&user_code),
        nonce_b64,
        status,
        expires_at,
        poll_interval,
        deep_link_tg,
        panel_fp,
        panel_pub_key,
    })
}

pub async fn poll_online_enrollment(
    panel_url: &str,
    keys: &DeviceIdentityKeys,
    request_id: &str,
    nonce_b64: &str,
    proxy_port: Option<u16>,
) -> Result<OnlineEnrollPollResult, String> {
    let base = panel_url.trim().trim_end_matches('/');
    let pop_sig_b64 = sign_poll_pop(keys, request_id, nonce_b64)?;
    let body = serde_json::to_vec(&json!({
        "request_id": request_id.trim(),
        "nonce_b64": nonce_b64.trim(),
        "pop_sig_b64": pop_sig_b64,
    }))
    .map_err(|e| format!("Ошибка сериализации poll-запроса: {e}"))?;

    let url = format!("{base}/api/device/enroll/poll");
    let resp = panel_http_request(
        &url,
        "POST",
        &[("Content-Type", "application/json")],
        Some(&body),
        proxy_port,
    )
    .await?;

    if !(200..=299).contains(&resp.status) {
        return Err(match resp.status {
            403 => format!(
                "Запрос отклонён или подписка неактивна ({})",
                extract_http_error(&resp)
            ),
            404 => "Запрос привязки не найден или уже удалён".to_string(),
            409 => format!(
                "Привязка уже завершена или достигнут лимит устройств ({})",
                extract_http_error(&resp)
            ),
            410 => "Срок действия кода привязки истёк, начните заново".to_string(),
            429 => "Превышен лимит попыток проверки привязки".to_string(),
            _ => extract_http_error(&resp),
        });
    }

    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("Некорректный ответ /api/device/enroll/poll: {e}"))?;
    let status = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending")
        .trim()
        .to_string();

    if status == "completed" {
        let device_id = val
            .get("device_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let sub_id = val
            .get("sub_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let access_token = val
            .get("access_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if device_id.is_empty() || access_token.is_empty() {
            return Err("Панель не вернула device_id или access_token".to_string());
        }
        let delivery_mode = normalize_delivery_mode(
            val.get("delivery_mode")
                .and_then(Value::as_str)
                .unwrap_or(DELIVERY_HTTPS_TG_FALLBACK),
        )
        .to_string();
        let profile_version = val
            .get("profile_version")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let panel_pub_key = val
            .get("panel_pub_key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let panel_fp = val
            .get("panel_fp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        return Ok(OnlineEnrollPollResult::Completed {
            device_id,
            sub_id,
            access_token,
            delivery_mode,
            profile_version,
            panel_pub_key,
            panel_fp,
        });
    }

    let poll_interval = val
        .get("poll_interval")
        .and_then(Value::as_u64)
        .unwrap_or(3)
        .clamp(1, 30);
    Ok(OnlineEnrollPollResult::Pending {
        status,
        poll_interval,
    })
}

pub async fn fetch_device_profile(
    session: &EnrolledPanelSession,
    keys: &DeviceIdentityKeys,
    proxy_port: Option<u16>,
) -> Result<FetchDeviceProfileResult, String> {
    let base = session.panel_url.trim().trim_end_matches('/');
    if base.is_empty() || session.access_token.trim().is_empty() {
        return Err("Сессия устройства не содержит адреса панели или токена доступа".to_string());
    }
    let htu = format!("{base}/api/device/profile");
    let now = now_unix_i64();
    let dpop = build_dpop_proof(keys, "GET", &htu, &session.access_token, now)?;
    let auth_header = format!("DPoP {}", session.access_token.trim());

    let resp = panel_http_request(
        &htu,
        "GET",
        &[("Authorization", &auth_header), ("DPoP", &dpop)],
        None,
        proxy_port,
    )
    .await?;

    if resp.status == 304 {
        return Ok(FetchDeviceProfileResult::UpToDate);
    }
    if !(200..=299).contains(&resp.status) {
        return Err(extract_http_error(&resp));
    }

    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("Некорректный ответ /api/device/profile: {e}"))?;
    if val.get("up_to_date").and_then(Value::as_bool) == Some(true) {
        return Ok(FetchDeviceProfileResult::UpToDate);
    }

    if let Some(resp_fp) = val.get("panel_fp").and_then(Value::as_str)
        && !session.panel_fp.trim().is_empty()
        && !constant_time_eq(resp_fp.trim(), session.panel_fp.trim())
    {
        return Err("Отпечаток панели в ответе профиля не совпадает с доверенным".to_string());
    }

    if let Some(bundle_val) = val.get("bundle") {
        let bundle: TachyonEncryptedBundle = serde_json::from_value(bundle_val.clone())
            .map_err(|e| format!("Некорректный контейнер bundle в ответе профиля: {e}"))?;
        let opened = open_encrypted_bundle(
            &bundle,
            keys,
            &session.panel_pub_key,
            &session.panel_fp,
            session.installed_version,
            None,
            now,
        )
        .map_err(|r| r.message(false).to_string())?;
        return Ok(FetchDeviceProfileResult::Profile {
            profile_version: opened.header.profile_version,
            delivery_mode: normalize_delivery_mode(&opened.header.delivery_mode).to_string(),
            bundle_id: opened.header.bundle_id,
            sub_remark: opened.header.sub_remark,
            payload: opened.payload,
        });
    }

    let profile = val.get("profile").cloned().ok_or_else(|| {
        "Ответ /api/device/profile не содержит поля profile или bundle".to_string()
    })?;
    let profile_version = val
        .get("profile_version")
        .and_then(Value::as_u64)
        .or_else(|| profile.get("profile_version").and_then(Value::as_u64))
        .unwrap_or(1)
        .max(1);
    if session.installed_version > 0 && profile_version < session.installed_version {
        return Err("Отклонён откат: версия профиля на сервере меньше установленной".to_string());
    }
    let delivery_mode = normalize_delivery_mode(
        val.get("delivery_mode")
            .and_then(Value::as_str)
            .unwrap_or(&session.delivery_mode),
    )
    .to_string();
    let sub_remark = val
        .get("sub_remark")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    Ok(FetchDeviceProfileResult::Profile {
        profile_version,
        delivery_mode,
        bundle_id: String::new(),
        sub_remark,
        payload: profile,
    })
}

pub async fn send_device_ack(
    session: &EnrolledPanelSession,
    keys: &DeviceIdentityKeys,
    applied_version: u64,
    status: &str,
    channel: &str,
    vpn_connected: bool,
    proxy_port: Option<u16>,
) -> Result<DeviceAckResponse, String> {
    let base = session.panel_url.trim().trim_end_matches('/');
    if base.is_empty() || session.access_token.trim().is_empty() {
        return Err("Нет активной DPoP-сессии для подтверждения версии".to_string());
    }
    let htu = format!("{base}/api/device/ack");
    let now = now_unix_i64();
    let dpop = build_dpop_proof(keys, "POST", &htu, &session.access_token, now)?;
    let auth_header = format!("DPoP {}", session.access_token.trim());
    let body = serde_json::to_vec(&json!({
        "applied_version": applied_version,
        "status": status,
        "channel": channel,
        "vpn_connected": vpn_connected,
    }))
    .map_err(|e| format!("Ошибка сериализации подтверждения версии: {e}"))?;

    let resp = panel_http_request(
        &htu,
        "POST",
        &[
            ("Authorization", &auth_header),
            ("DPoP", &dpop),
            ("Content-Type", "application/json"),
        ],
        Some(&body),
        proxy_port,
    )
    .await?;

    if !(200..=299).contains(&resp.status) {
        return Err(extract_http_error(&resp));
    }
    serde_json::from_slice::<DeviceAckResponse>(&resp.body)
        .map_err(|e| format!("Некорректный ответ /api/device/ack: {e}"))
}

pub async fn send_offline_ack_http(
    panel_url: &str,
    ack: &OfflineVersionAck,
    proxy_port: Option<u16>,
) -> Result<(), String> {
    let base = panel_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("Не задан адрес панели для отправки offline-ack".to_string());
    }
    let url = format!("{base}/api/device/offline-ack");
    let body =
        serde_json::to_vec(ack).map_err(|e| format!("Ошибка сериализации offline-ack: {e}"))?;
    let resp = panel_http_request(
        &url,
        "POST",
        &[("Content-Type", "application/json")],
        Some(&body),
        proxy_port,
    )
    .await?;
    if !(200..=299).contains(&resp.status) {
        return Err(extract_http_error(&resp));
    }
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    struct TestPanelSigner {
        sk: SigningKey,
        pub_b64: String,
        fp: String,
        key_id: String,
    }

    impl TestPanelSigner {
        fn generate() -> Self {
            let sk = loop {
                let b = random_bytes::<32>().unwrap();
                if let Ok(k) = SigningKey::from_slice(&b) {
                    break k;
                }
            };
            let spki = sk.verifying_key().to_public_key_der().unwrap();
            let (key_id, fp) = compute_panel_fingerprint(spki.as_bytes());
            Self {
                sk,
                pub_b64: B64_URL.encode(spki.as_bytes()),
                fp,
                key_id,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn seal_bundle(
            &self,
            kind: &str,
            device_id: &str,
            device_name: &str,
            recipient_keys: &DeviceIdentityKeys,
            delivery_mode: &str,
            profile_version: u64,
            issued_at: i64,
            bundle_expires_at: i64,
            request_nonce_b64: &str,
            inner_profile: &Value,
        ) -> TachyonEncryptedBundle {
            let rec_enc = parse_x25519_public_key_b64(&recipient_keys.enc_pub_b64).unwrap();
            let eph_priv = random_bytes::<32>().unwrap();
            let eph_sec = X25519StaticSecret::from(eph_priv);
            let eph_pub = X25519PublicKey::from(&eph_sec);
            let shared = eph_sec.diffie_hellman(&X25519PublicKey::from(rec_enc));
            let nonce_12 = random_bytes::<12>().unwrap();

            let header = EncryptedBundleHeader {
                v: 1,
                kind: kind.to_string(),
                bundle_id: "bnd_0123456789abcdef".to_string(),
                panel_key_id: self.key_id.clone(),
                panel_fp: self.fp.clone(),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                recipient_enc_pub_b64: recipient_keys.enc_pub_b64.clone(),
                recipient_sign_pub_b64: recipient_keys.sign_pub_b64.clone(),
                platform: "windows".to_string(),
                sub_id: "sub_home".to_string(),
                sub_remark: "Home".to_string(),
                delivery_mode: delivery_mode.to_string(),
                profile_version,
                issued_at,
                bundle_expires_at,
                sub_expires_at: 0,
                credentials_expires_at: 0,
                request_nonce_b64: request_nonce_b64.to_string(),
                ephemeral_x25519_pub_b64: B64_URL.encode(eph_pub.as_bytes()),
                nonce_12_b64: B64_URL.encode(nonce_12),
            };
            let header_bytes = serde_json::to_vec(&header).unwrap();
            let plain_json = serde_json::to_vec(inner_profile).unwrap();
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(&plain_json).unwrap();
            let compressed = gz.finish().unwrap();

            let key = derive_bundle_key(shared.as_bytes(), &header_bytes).unwrap();
            let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_12),
                    Payload {
                        msg: &compressed,
                        aad: &header_bytes,
                    },
                )
                .unwrap();

            let sig_input = bundle_sig_input(&header_bytes, &ciphertext);
            let sig: Signature = self.sk.sign(&sig_input);
            TachyonEncryptedBundle {
                format: "tachyon-bundle-v1".to_string(),
                header,
                ciphertext_b64: B64_URL.encode(&ciphertext),
                panel_sig_b64: B64_URL.encode(sig.to_bytes()),
            }
        }
    }

    fn sample_v2_profile() -> Value {
        json!({
            "schema_version": 2,
            "device_id": "dev_0123456789abcdef",
            "sub_id": "sub_home",
            "platform": "windows",
            "profile_version": 1,
            "credentials_version": 1,
            "format": "tachyon",
            "config": {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "DE Frankfurt",
                        "server": "198.51.100.10",
                        "server_port": 443,
                        "uuid": "11111111-1111-4111-8111-111111111111",
                        "flow": "xtls-rprx-vision",
                        "tls": {
                            "enabled": true,
                            "server_name": "example.com"
                        }
                    }
                ]
            },
            "uris": [
                "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?security=tls&sni=example.com&flow=xtls-rprx-vision#DE%20Frankfurt"
            ],
            "shared_credential_protocols": []
        })
    }

    #[test]
    fn keygen_and_store_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("tachyon-dev-enroll-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("device_enroll.dat");

        let mut store = DeviceEnrollStore::default();
        let keys = ensure_device_identity_keys(&mut store).unwrap();
        assert!(validate_device_identity_keys(&keys));
        store.session = Some(EnrolledPanelSession {
            panel_url: "https://panel.example.com".to_string(),
            panel_pub_key: "pk".to_string(),
            panel_fp: "TP-0000-0000-0000-0000".to_string(),
            bot_username: "my_bot".to_string(),
            device_id: "dev_abc".to_string(),
            sub_id: "sub_home".to_string(),
            device_name: "Desktop".to_string(),
            delivery_mode: DELIVERY_HTTPS_TG_FALLBACK.to_string(),
            access_token: "TACHYON-DEV-V1.abc.def".to_string(),
            installed_version: 2,
            last_sync_at: 1700000000,
            last_sync_channel: "https".to_string(),
            last_error: String::new(),
            pending_offline_nonce: String::new(),
        });
        save_device_enroll_store_to(&path, &store).unwrap();

        #[cfg(target_os = "windows")]
        {
            let raw = fs::read(&path).unwrap();
            assert!(raw.starts_with(DPAPI_MAGIC));
            let as_str = String::from_utf8_lossy(&raw);
            assert!(!as_str.contains("TACHYON-DEV-V1.abc.def"));
            assert!(!as_str.contains("BEGIN PRIVATE KEY"));
        }

        let loaded = load_device_enroll_store_from(&path).unwrap();
        assert_eq!(loaded.keys, Some(keys));
        assert_eq!(loaded.session, store.session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pop_dpop_and_offline_primitives_verify_cleanly() {
        let keys = generate_device_identity_keys().unwrap();
        let (vk, _) = parse_p256_verifying_key_b64(&keys.sign_pub_b64).unwrap();

        let nonce_b64 = B64_URL.encode([7u8; 24]);
        let pop_start = sign_enroll_pop(&keys, &nonce_b64, "windows", "Workstation").unwrap();
        let msg_start =
            canonical_enroll_pop_bytes(&nonce_b64, &keys.enc_pub_b64, "windows", "Workstation");
        let sig_start = Signature::from_slice(&B64_URL.decode(&pop_start).unwrap()).unwrap();
        vk.verify(&msg_start, &sig_start).unwrap();

        let pop_poll = sign_poll_pop(&keys, "enr_123456", &nonce_b64).unwrap();
        let msg_poll = canonical_poll_pop_bytes("enr_123456", &nonce_b64);
        let sig_poll = Signature::from_slice(&B64_URL.decode(&pop_poll).unwrap()).unwrap();
        vk.verify(&msg_poll, &sig_poll).unwrap();

        let dpop = build_dpop_proof(
            &keys,
            "GET",
            "https://panel.example.com/api/device/profile",
            "TACHYON-DEV-V1.pay.sig",
            1700000020,
        )
        .unwrap();
        let parts: Vec<&str> = dpop.split('.').collect();
        assert_eq!(parts.len(), 3);
        let hdr: Value = serde_json::from_slice(&B64_URL.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(hdr["typ"], json!("dpop+jwt"));
        assert_eq!(hdr["alg"], json!("ES256"));
        let body: Value = serde_json::from_slice(&B64_URL.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(body["htm"], json!("GET"));
        assert_eq!(
            body["htu"],
            json!("https://panel.example.com/api/device/profile")
        );
        assert_eq!(
            body["ath"],
            json!(B64_URL.encode(Sha256::digest(b"TACHYON-DEV-V1.pay.sig")))
        );
        let sig_dpop = Signature::from_slice(&B64_URL.decode(parts[2]).unwrap()).unwrap();
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig_dpop)
            .unwrap();

        let built_req = build_offline_enroll_request(&keys, "MyPC", 1700001000).unwrap();
        assert!(built_req.uri.starts_with("tachyon://enroll-req/"));
        assert_eq!(built_req.request.v, 1);
        assert_eq!(built_req.request.kind, "offline_enroll_request");
        assert_eq!(built_req.request.user_code.len(), 6);

        let built_ack =
            build_offline_version_ack(&keys, "dev_0123", 3, "bnd_9999", 1700001030).unwrap();
        assert!(built_ack.uri.starts_with("tachyon://ack/"));
        assert_eq!(built_ack.ack.v, 1);
        assert_eq!(built_ack.ack.kind, "offline_version_ack");
        let ack_msg = canonical_offline_ack_bytes("dev_0123", 3, "bnd_9999", 1700001030);
        let ack_sig =
            Signature::from_slice(&B64_URL.decode(&built_ack.ack.sig_b64).unwrap()).unwrap();
        vk.verify(&ack_msg, &ack_sig).unwrap();
    }

    #[test]
    fn parse_invite_and_enroll_uris_and_preserve_ticket() {
        let panel = TestPanelSigner::generate();
        let invite_json = json!({
            "v": 2,
            "type": "invite",
            "panel_url": "https://panel.example.com/",
            "bot_username": "@my_bot",
            "invite_token": "InvToken123456",
            "panel_pub_key": panel.pub_b64,
            "panel_fp": panel.fp,
            "delivery_mode": "https_tg_fallback",
            "expires_at": 1800000000
        });
        let invite_uri = format!(
            "tachyon://invite/{}",
            B64_URL.encode(serde_json::to_vec(&invite_json).unwrap())
        );
        let parsed = parse_invite_or_enroll_uri(&invite_uri).unwrap();
        assert_eq!(parsed.kind, "invite");
        assert_eq!(parsed.panel_url, "https://panel.example.com");
        assert_eq!(parsed.bot_username, "my_bot");
        assert_eq!(parsed.token, "InvToken123456");

        let enroll_json = json!({
            "v": 2,
            "type": "enroll",
            "panel_url": "https://panel.example.com",
            "bot_username": "my_bot",
            "token": "EnrTok987",
            "panel_pub_key": panel.pub_b64,
            "panel_fp": panel.fp,
            "delivery_mode": "tg_only"
        });
        let enroll_uri = format!(
            "tachyon://enroll/{}",
            B64_URL.encode(serde_json::to_vec(&enroll_json).unwrap())
        );
        let parsed_e = parse_invite_or_enroll_uri(&enroll_uri).unwrap();
        assert_eq!(parsed_e.kind, "enroll");
        assert_eq!(parsed_e.token, "EnrTok987");
        assert_eq!(parsed_e.delivery_mode, DELIVERY_TG_ONLY);

        assert!(parse_invite_or_enroll_uri("tachyon://ticket/abc").is_err());
    }

    #[test]
    fn bundle_roundtrip_and_strict_rejections() {
        let panel = TestPanelSigner::generate();
        let rogue = TestPanelSigner::generate();
        let alice = generate_device_identity_keys().unwrap();
        let bob = generate_device_identity_keys().unwrap();
        let now = 1_700_000_000i64;
        let profile = sample_v2_profile();

        let bundle = panel.seal_bundle(
            "offline_enroll_response",
            "dev_0123456789abcdef",
            "AlicePC",
            &alice,
            DELIVERY_TG_ONLY,
            2,
            now,
            now + 3600,
            "req_nonce_123",
            &profile,
        );

        // Valid open + profile extraction
        let opened = open_encrypted_bundle(
            &bundle,
            &alice,
            &panel.pub_b64,
            &panel.fp,
            1,
            Some("req_nonce_123"),
            now + 10,
        )
        .unwrap();
        let extracted = extract_nodes_and_routing_from_device_profile(&opened.payload).unwrap();
        assert_eq!(extracted.servers.len(), 1);

        // 1. Untrusted panel fingerprint / self-signed TOFU blocked
        assert_eq!(
            open_encrypted_bundle(
                &bundle,
                &alice,
                &rogue.pub_b64,
                &rogue.fp,
                0,
                Some("req_nonce_123"),
                now + 10,
            )
            .unwrap_err(),
            BundleRejectReason::UntrustedPanelFingerprint
        );
        assert_eq!(
            open_encrypted_bundle(&bundle, &alice, "", "", 0, Some("req_nonce_123"), now + 10,)
                .unwrap_err(),
            BundleRejectReason::UntrustedPanelFingerprint
        );

        // 2. Wrong recipient
        assert_eq!(
            open_encrypted_bundle(
                &bundle,
                &bob,
                &panel.pub_b64,
                &panel.fp,
                0,
                Some("req_nonce_123"),
                now + 10,
            )
            .unwrap_err(),
            BundleRejectReason::WrongRecipient
        );

        // 3. Nonce mismatch
        assert_eq!(
            open_encrypted_bundle(
                &bundle,
                &alice,
                &panel.pub_b64,
                &panel.fp,
                0,
                Some("wrong_nonce"),
                now + 10,
            )
            .unwrap_err(),
            BundleRejectReason::NonceMismatch
        );

        // 4. Tampered ciphertext (signature check catches it before AEAD)
        let mut tampered = bundle.clone();
        let mut ct = B64_URL.decode(&tampered.ciphertext_b64).unwrap();
        ct[0] ^= 0xff;
        tampered.ciphertext_b64 = B64_URL.encode(&ct);
        assert_eq!(
            open_encrypted_bundle(
                &tampered,
                &alice,
                &panel.pub_b64,
                &panel.fp,
                0,
                Some("req_nonce_123"),
                now + 10,
            )
            .unwrap_err(),
            BundleRejectReason::InvalidSignature
        );

        // 5. Expired bundle
        assert_eq!(
            open_encrypted_bundle(
                &bundle,
                &alice,
                &panel.pub_b64,
                &panel.fp,
                0,
                Some("req_nonce_123"),
                now + 3600,
            )
            .unwrap_err(),
            BundleRejectReason::BundleExpired
        );

        // 6. Rollback rejected (profile_version 2 <= installed_version 2)
        assert_eq!(
            open_encrypted_bundle(
                &bundle,
                &alice,
                &panel.pub_b64,
                &panel.fp,
                2,
                Some("req_nonce_123"),
                now + 10,
            )
            .unwrap_err(),
            BundleRejectReason::RollbackRejected
        );
    }

    #[test]
    fn extract_profile_rejects_empty_or_bad_schema() {
        assert!(
            extract_nodes_and_routing_from_device_profile(&json!({
                "schema_version": 1,
                "uris": ["vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443#N"]
            }))
            .is_err()
        );

        assert!(
            extract_nodes_and_routing_from_device_profile(&json!({
                "schema_version": 2,
                "config": {},
                "uris": []
            }))
            .is_err()
        );
    }
}
