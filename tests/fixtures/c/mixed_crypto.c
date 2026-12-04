/* Mixed crypto usage for the PQC scanner fixture suite: RSA keygen via the
 * modern EVP API, AES-GCM symmetric encryption, a PQC liboqs KEM call, and
 * a SHA-256 hash. */
#include <openssl/evp.h>
#include <oqs/oqs.h>

/* Legacy RSA keypair generation, still used for the old signing path. */
EVP_PKEY *generate_legacy_keypair(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* AES-GCM remains fine against quantum attackers in practice. */
int encrypt_session_payload(unsigned char *key, unsigned char *iv,
                             unsigned char *plaintext, int len,
                             unsigned char *ciphertext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    int out_len = 0;
    EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

/* Kyber/ML-KEM key encapsulation for the new quantum-safe handshake path. */
OQS_KEM *negotiate_pq_handshake(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    return kem;
}

/* Content-addressed hash for build artifacts, not security sensitive. */
void fingerprint_artifact(const unsigned char *data, size_t len,
                           unsigned char *digest_out) {
    unsigned int digest_len = 0;
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mdctx, data, len);
    EVP_DigestFinal_ex(mdctx, digest_out, &digest_len);
    EVP_MD_CTX_free(mdctx);
}
