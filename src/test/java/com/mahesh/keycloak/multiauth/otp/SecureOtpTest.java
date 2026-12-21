package com.mahesh.keycloak.multiauth.otp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;

import org.junit.jupiter.api.Test;

class SecureOtpTest {

    @Test
    void generatesNumericOtpOfRequestedLength() {
        for (int len : new int[] { 4, 6, 8 }) {
            String otp = SecureOtp.generate(len);
            assertEquals(len, otp.length());
            assertTrue(otp.matches("\\d{" + len + "}"));
        }
    }

    @Test
    void hashesAndMatchesConstantTime() {
        String otp = SecureOtp.generate(6);
        byte[] salt = SecureOtp.newSalt();
        String saltB64 = Base64.getEncoder().encodeToString(salt);
        String hash = SecureOtp.hash(otp, salt);

        assertTrue(SecureOtp.matches(otp, saltB64, hash));
        assertFalse(SecureOtp.matches("000000".equals(otp) ? "111111" : "000000", saltB64, hash));
        assertFalse(SecureOtp.matches(null, saltB64, hash));
        assertFalse(SecureOtp.matches(otp, null, hash));
        assertFalse(SecureOtp.matches(otp, saltB64, null));
    }
}
