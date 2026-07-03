package com.mahesh.keycloak.multiauth.otp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Cryptographically secure numeric OTP generation and salted hashing.
 * The plain OTP is emailed but never stored — only a salted SHA-256 hash is
 * kept in the authentication session, and comparison is constant-time.
 */
public final class SecureOtp {

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecureOtp() {
    }

    /** Generate a numeric OTP of the given length using {@link SecureRandom}. */
    public static String generate(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(RANDOM.nextInt(10));
        }
        return sb.toString();
    }

    public static byte[] newSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return salt;
    }

    public static String hash(String otp, byte[] salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            byte[] digest = md.digest(otp.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to hash OTP", e);
        }
    }

    /** Constant-time comparison of a submitted OTP against the stored hash. */
    public static boolean matches(String submitted, String saltB64, String expectedHashB64) {
        if (submitted == null || saltB64 == null || expectedHashB64 == null) {
            return false;
        }
        byte[] salt = Base64.getDecoder().decode(saltB64);
        String actual = hash(submitted, salt);
        return MessageDigest.isEqual(
                actual.getBytes(StandardCharsets.UTF_8),
                expectedHashB64.getBytes(StandardCharsets.UTF_8));
    }
}
