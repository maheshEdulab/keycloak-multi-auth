package com.mahesh.keycloak.multiauth.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Secret material for a stored MPIN credential (serialised into the credential's
 * {@code secretData} JSON column). Only the salt and the derived hash are kept —
 * never the raw MPIN.
 */
public class MpinSecretData {

    private final String salt;   // base64
    private final String value;  // base64 PBKDF2 hash

    @JsonCreator
    public MpinSecretData(@JsonProperty("salt") String salt,
                          @JsonProperty("value") String value) {
        this.salt = salt;
        this.value = value;
    }

    public String getSalt() {
        return salt;
    }

    public String getValue() {
        return value;
    }
}
