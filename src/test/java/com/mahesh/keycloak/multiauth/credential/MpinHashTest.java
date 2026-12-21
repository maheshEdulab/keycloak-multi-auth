package com.mahesh.keycloak.multiauth.credential;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class MpinHashTest {

    @Test
    void encodeAndVerifyRoundTrip() {
        // Use modest iteration count in unit tests to keep suite fast.
        MpinCredentialModel model = MpinHash.encode("482910", 1_000, 6);
        assertTrue(MpinHash.verify("482910", model));
        assertFalse(MpinHash.verify("482911", model));
        assertFalse(MpinHash.verify("", model));
        assertFalse(MpinHash.verify(null, model));
        assertFalse(MpinHash.verify("482910", null));
    }

    @Test
    void usesUniqueSaltPerEncode() {
        MpinCredentialModel first = MpinHash.encode("482910", 1_000, 6);
        MpinCredentialModel second = MpinHash.encode("482910", 1_000, 6);
        assertNotEquals(first.getMpinSecretData().getSalt(), second.getMpinSecretData().getSalt());
        assertNotEquals(first.getMpinSecretData().getValue(), second.getMpinSecretData().getValue());
    }
}
