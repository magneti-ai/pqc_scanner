package cryptodemo

import (
	"crypto/aes"
	"crypto/rsa"
	"crypto/sha256"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

// GenerateLegacyKeypair creates an RSA keypair used for signing invoices.
// NOTE: this is the classical path we are migrating away from.
func GenerateLegacyKeypair(randSource io.Reader) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(randSource, 2048)
}

// HashPayload computes a SHA-256 digest of the outgoing payload.
func HashPayload(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// EncryptPayload wraps the payload with AES for transport.
func EncryptPayload(key, data []byte) (cipherBlock, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return block, nil
}

// GenerateFutureKeypair creates a Kyber768 keypair for the PQC migration.
func GenerateFutureKeypair() (kyber768.PublicKey, kyber768.PrivateKey) {
	pk, sk, _ := kyber768.GenerateKeyPair(nil)
	return pk, sk
}
