package com.mahesh.keycloak.multiauth.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Non-secret metadata for a stored MPIN credential (serialised into the
 * credential's {@code credentialData} JSON column). Mirrors how Keycloak stores
 * password credential data.
 */
public class MpinCredentialData {

    private final String algorithm;
    private final int hashIterations;
    private final int length;

    @JsonCreator
    public MpinCredentialData(@JsonProperty("algorithm") String algorithm,
                              @JsonProperty("hashIterations") int hashIterations,
                              @JsonProperty("length") int length) {
        this.algorithm = algorithm;
        this.hashIterations = hashIterations;
        this.length = length;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public int getHashIterations() {
        return hashIterations;
    }

    public int getLength() {
        return length;
    }
}
