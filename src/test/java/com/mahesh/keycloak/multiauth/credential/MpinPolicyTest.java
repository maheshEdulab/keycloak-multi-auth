package com.mahesh.keycloak.multiauth.credential;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class MpinPolicyTest {

    @Test
    void acceptsValidMpinWithoutExactLength() {
        assertNull(MpinPolicy.validate("4829", "4829"));
        assertNull(MpinPolicy.validate("48291", "48291"));
        assertNull(MpinPolicy.validate("482910", "482910"));
        assertNull(MpinPolicy.validate("4829103", "4829103"));
        assertNull(MpinPolicy.validate("48291037", "48291037"));
        assertNull(MpinPolicy.validate("4829", "4829", null));
    }

    @Test
    void enforcesExactLengthWhenConfigured() {
        assertNull(MpinPolicy.validate("4829", "4829", 4));
        assertEquals("multiAuthMpinInvalidExactLength", MpinPolicy.validate("482910", "482910", 4));
        assertNull(MpinPolicy.validate("482910", "482910", 6));
        assertEquals("multiAuthMpinInvalidExactLength", MpinPolicy.validate("4829", "4829", 6));
        assertEquals("multiAuthMpinInvalidExactLength", MpinPolicy.validate("48291037", "48291037", 6));
    }

    @Test
    void rejectsNonNumericOrOutOfRange() {
        assertEquals("multiAuthMpinInvalidFormat", MpinPolicy.validate(null, null));
        assertEquals("multiAuthMpinInvalidFormat", MpinPolicy.validate("123", "123"));
        assertEquals("multiAuthMpinInvalidFormat", MpinPolicy.validate("12ab", "12ab"));
        assertEquals("multiAuthMpinInvalidFormat", MpinPolicy.validate("123456789", "123456789"));
    }

    @Test
    void rejectsWeakPatterns() {
        assertEquals("multiAuthMpinTooWeak", MpinPolicy.validate("1111", "1111"));
        assertEquals("multiAuthMpinTooWeak", MpinPolicy.validate("123456", "123456", 6));
        assertEquals("multiAuthMpinTooWeak", MpinPolicy.validate("987654", "987654", 6));
        assertEquals("multiAuthMpinTooWeak", MpinPolicy.validate("8901", "8901"));
    }

    @Test
    void rejectsMismatch() {
        assertEquals("multiAuthMpinMismatch", MpinPolicy.validate("482910", "482911", 6));
    }
}
