// Mixed crypto usage for the PQC scanner fixture suite.

use aes_gcm::{Aes256Gcm, Key, Nonce};
use pqcrypto_kyber::kyber768;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

/// Legacy RSA keypair generation, kept around for the old signing path.
fn generate_legacy_keypair() -> RsaPrivateKey {
    let mut rng = rand::thread_rng();
    RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key")
}

/// Hash an uploaded file for an integrity check.
fn hash_file(contents: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(contents);
    hasher.finalize().into()
}

/// Encrypt a payload symmetrically before sending it over the wire.
fn encrypt_payload(key: &Key<Aes256Gcm>, nonce: &Nonce, data: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    use aes_gcm::KeyInit;
    let cipher = Aes256Gcm::new(key);
    cipher.encrypt(nonce, data).expect("encryption failure")
}

/// Generate a post-quantum keypair for the migration path.
fn generate_future_keypair() -> (kyber768::PublicKey, kyber768::SecretKey) {
    kyber768::keypair()
}
