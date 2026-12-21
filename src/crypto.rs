//
// PBKDF2 derivation
//
use std::num::NonZeroU32;

use data_encoding::{Encoding, HEXLOWER};
use ring::{digest, pbkdf2};

const DIGEST_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const OUTPUT_LEN: usize = digest::SHA256_OUTPUT_LEN;

pub fn hash_password(secret: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; OUTPUT_LEN]; // Initialize array with zeros

    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::derive(DIGEST_ALG, iterations, salt, secret, &mut out);

    out
}

pub fn verify_password_hash(secret: &[u8], salt: &[u8], previous: &[u8], iterations: u32) -> bool {
    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::verify(DIGEST_ALG, iterations, salt, secret, previous).is_ok()
}

//
// HMAC
//
/// 计算 `AesCbc256_HmacSha256_B64`（类型 2）格式的密文，与 Bitwarden 客户端的 EncString 一致。
/// 格式：`2.<base64(iv)>|<base64(密文)>|<base64(mac)>`
fn encrypt_cbc_hmac(plaintext: &[u8], enc_key: &[u8], mac_key: &[u8]) -> String {
    use openssl::symm::{Cipher, encrypt};
    use ring::hmac;

    let iv = get_random_bytes::<16>();
    let ciphertext = encrypt(Cipher::aes_256_cbc(), enc_key, Some(&iv), plaintext).expect("AES-256-CBC 加密失败");

    let mut mac_input = iv.to_vec();
    mac_input.extend_from_slice(&ciphertext);
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, mac_key), &mac_input);

    format!(
        "2.{}|{}|{}",
        data_encoding::BASE64.encode(&iv),
        data_encoding::BASE64.encode(&ciphertext),
        data_encoding::BASE64.encode(mac.as_ref())
    )
}

/// 主密钥派生后的 HKDF-Expand，客户端用它把主密钥拉伸出加密键与校验键。
fn hkdf_expand(key: &[u8; 32], info: &[u8]) -> [u8; 32] {
    use ring::hkdf;

    let mut out = [0u8; 32];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, key)
        .expand(&[info], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut out))
        .expect("HKDF-SHA256 输出 32 字节");
    out
}

/// 服务端替新用户生成的一套密钥，等价于客户端注册时自己算出来的那套。
pub struct GeneratedUserKeys {
    /// 登录用的主密码认证哈希（客户端本地派生，服务端再套一层自己的加盐哈希）
    pub master_password_hash: String,
    /// 被拉伸主密钥包裹的用户密钥（存入 akey 字段）
    pub wrapped_user_key: String,
    /// 被用户密钥包裹的 PKCS#8 RSA 私钥
    pub private_key: String,
    /// SPKI 格式的 RSA 公钥
    pub public_key: String,
}

/// 用「邮箱 + 明文密码」生成一整套可直接登录的账户密钥。
/// 客户端拿到后能正常解密自己的密码库，无需再走注册流程。
pub fn generate_user_keys(password: &str, salt: &str, iterations: u32) -> GeneratedUserKeys {
    use data_encoding::BASE64;
    use openssl::{pkey::PKey, rsa::Rsa};

    // 1. 主密钥 = PBKDF2(密码, 邮箱小写, 迭代次数)
    let master_key = hash_password(password.as_bytes(), salt.as_bytes(), iterations);
    let master_key: [u8; 32] = master_key.as_slice().try_into().expect("PBKDF2 输出 32 字节");
    // 2. 认证哈希 = PBKDF2(主密钥, 密码, 1)，客户端登录时提交的就是它
    let master_password_hash = BASE64.encode(&hash_password(&master_key, password.as_bytes(), 1));

    // 3. 拉伸出加密键与校验键
    let stretched_enc = hkdf_expand(&master_key, b"enc");
    let stretched_mac = hkdf_expand(&master_key, b"mac");

    // 4. 随机用户密钥，用拉伸主密钥包裹
    let user_key = get_random_bytes::<64>();
    let wrapped_user_key = encrypt_cbc_hmac(&user_key, &stretched_enc, &stretched_mac);

    // 5. RSA 密钥对，私钥用用户密钥包裹
    let key_pair = PKey::from_rsa(Rsa::generate(2048).expect("生成 RSA 密钥失败")).expect("封装 RSA 密钥失败");
    let private_key = encrypt_cbc_hmac(
        &key_pair.private_key_to_pkcs8().expect("导出 PKCS#8 私钥失败"),
        &user_key[..32],
        &user_key[32..],
    );
    let public_key = BASE64.encode(&key_pair.public_key_to_der().expect("导出 RSA 公钥失败"));

    GeneratedUserKeys {
        master_password_hash,
        wrapped_user_key,
        private_key,
        public_key,
    }
}

//
// Random values
//

/// Return an array holding `N` random bytes.
pub fn get_random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};

    let mut array = [0; N];
    SystemRandom::new().fill(&mut array).expect("Error generating random values");

    array
}

/// Encode random bytes using the provided function.
pub fn encode_random_bytes<const N: usize>(e: &Encoding) -> String {
    e.encode(&get_random_bytes::<N>())
}

/// Generates a random string over a specified alphabet.
pub fn get_random_string(alphabet: &[u8], num_chars: usize) -> String {
    // Ref: https://rust-lang-nursery.github.io/rust-cookbook/algorithms/randomness.html
    use rand::RngExt;
    let mut rng = rand::rng();

    (0..num_chars)
        .map(|_| {
            let i = rng.random_range(0..alphabet.len());
            char::from(alphabet[i])
        })
        .collect()
}

/// Generates a random numeric string.
pub fn get_random_string_numeric(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789";
    get_random_string(ALPHABET, num_chars)
}

/// Generates a random alphanumeric string.
pub fn get_random_string_alphanum(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                              abcdefghijklmnopqrstuvwxyz\
                              0123456789";
    get_random_string(ALPHABET, num_chars)
}

/// Generates a numeric token for email-based verifications.
pub fn generate_send_file_id() -> String {
    // Send File IDs are globally scoped, so make them longer to avoid collisions.
    // 只用十六进制字符：路由参数守卫只接受字母、数字与 `-`，
    // base64url 的 `_` 会让 `/sends/<id>/file/<file_id>` 直接被拒（422）。
    encode_random_bytes::<32>(&HEXLOWER) // 256 bits
}

pub fn generate_email_token(token_size: u8) -> String {
    get_random_string_numeric(token_size as usize)
}

/// Generates a personal API key.
/// Upstream uses 30 chars, which is ~178 bits of entropy.
pub fn generate_api_key() -> String {
    get_random_string_alphanum(30)
}

//
// Constant time compare
//
pub fn ct_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(a: T, b: U) -> bool {
    use subtle::ConstantTimeEq;
    a.as_ref().ct_eq(b.as_ref()).into()
}

//
// SHA256
//
pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, data).as_ref())
}
