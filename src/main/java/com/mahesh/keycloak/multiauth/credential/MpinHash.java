package com.mahesh.keycloak.multiauth.credential;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * PBKDF2 hashing for the MPIN — the same primitive Keycloak uses for passwords
 * (pbkdf2-sha512). The raw MPIN is never stored; verification is constant-time
 * to avoid timing attacks.
 */
public final class MpinHash {

    public static final String ALGORITHM = "pbkdf2-sha512";
    private static final String PBKDF2 = "PBKDF2WithHmacSHA512";
    public static final int DEFAULT_ITERATIONS = 210_000;
    private static final int SALT_BYTES = 16;
    private static final int KEY_BITS = 512;

    private static final SecureRandom RANDOM = new SecureRandom();

    private MpinHash() {
    }

    /** Hash a raw MPIN into a stored {@link MpinCredentialModel}. */
    public static MpinCredentialModel encode(String rawMpin, int iterations, int length) {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        String hash = pbkdf2(rawMpin.toCharArray(), salt, iterations);
        return MpinCredentialModel.createFromValues(ALGORITHM, salt, iterations, length, hash);
    }

    /** Constant-time verify of a raw MPIN against a stored credential. */
    public static boolean verify(String rawMpin, MpinCredentialModel model) {
        if (rawMpin == null || model == null) {
            return false;
        }
        MpinSecretData secret = model.getMpinSecretData();
        MpinCredentialData data = model.getMpinCredentialData();
        if (secret == null || data == null || secret.getSalt() == null || secret.getValue() == null) {
            return false;
        }
        try {
            byte[] salt = Base64.getDecoder().decode(secret.getSalt());
            String actual = pbkdf2(rawMpin.toCharArray(), salt, data.getHashIterations());
            return constantTimeEquals(actual, secret.getValue());
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String pbkdf2(char[] value, byte[] salt, int iterations) {
        try {
            KeySpec spec = new PBEKeySpec(value, salt, iterations, KEY_BITS);
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2);
            byte[] key = factory.generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(key);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to hash MPIN", e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
