// Mixed crypto usage for the PQC scanner fixture suite: RSA keygen, AES
// symmetric encryption, a native .NET 10 ML-KEM call, and a SHA-256 hash.
using System.Security.Cryptography;

namespace CryptoDemo
{
    public static class MixedCrypto
    {
        // Legacy RSA keypair generation, still used for the old signing path.
        public static RSA GenerateLegacyKeyPair()
        {
            return RSA.Create(2048);
        }

        // AES-GCM remains fine against quantum attackers in practice.
        public static Aes NewAesCipher()
        {
            return Aes.Create();
        }

        // ML-KEM key encapsulation for the new quantum-safe handshake path.
        public static MLKem GenerateFutureKeyPair()
        {
            return MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        }

        // Integrity check digest for uploaded files.
        public static byte[] HashFile(byte[] contents)
        {
            using SHA256 sha256 = SHA256.Create();
            return sha256.ComputeHash(contents);
        }
    }
}
