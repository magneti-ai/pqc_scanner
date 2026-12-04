package com.example.cryptodemo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;

public class MixedCrypto {

    // Legacy RSA keypair generation, still used for the old signing path.
    public static java.security.KeyPair generateLegacyKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    // Post-quantum keypair generation via Bouncy Castle's PQC provider.
    public static java.security.KeyPair generateFutureKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Dilithium", "BCPQC");
        return kpg.generateKeyPair();
    }

    // Symmetric encryption for data at rest.
    public static Cipher newAesCipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    // Integrity check digest for uploaded files.
    public static byte[] hashFile(byte[] contents) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(contents);
    }
}
