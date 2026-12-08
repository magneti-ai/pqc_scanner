package com.example.cryptodemo

import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.Cipher

// Legacy RSA keypair generation, still used for the old signing path.
fun generateLegacyKeyPair(): java.security.KeyPair {
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(2048)
    return kpg.generateKeyPair()
}

// Post-quantum keypair generation via Bouncy Castle's PQC provider.
fun generateFutureKeyPair(): java.security.KeyPair {
    val kpg = KeyPairGenerator.getInstance("Dilithium", "BCPQC")
    return kpg.generateKeyPair()
}

// Bouncy Castle's lightweight (non-JCA) generator - no `new` keyword in
// Kotlin, unlike the equivalent Java call this rule also covers.
fun generateLegacyEcKeyPair(): ECKeyPairGenerator {
    return ECKeyPairGenerator()
}

// Symmetric encryption for data at rest.
fun newAesCipher(): Cipher {
    return Cipher.getInstance("AES/GCM/NoPadding")
}

// Integrity check digest for uploaded files.
fun hashFile(contents: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    return digest.digest(contents)
}
