package com.mahesh.keycloak.multiauth.credential;

import java.io.IOException;

import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialModel;
import org.keycloak.util.JsonSerialization;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * A stored MPIN credential. Structured exactly like Keycloak's own
 * {@code PasswordCredentialModel} — non-secret {@link MpinCredentialData} plus
 * secret {@link MpinSecretData}, each held as JSON — so it participates in the
 * standard credential store, account console and required actions.
 */
public class MpinCredentialModel extends CredentialModel {

    public static final String TYPE = MultiAuthConstants.MPIN_CREDENTIAL_TYPE;

    private final MpinCredentialData credentialData;
    private final MpinSecretData secretData;

    private MpinCredentialModel(MpinCredentialData credentialData, MpinSecretData secretData) {
        this.credentialData = credentialData;
        this.secretData = secretData;
    }

    /** Build a brand-new credential from already-hashed values. */
    public static MpinCredentialModel createFromValues(String algorithm,
                                                       byte[] salt,
                                                       int hashIterations,
                                                       int length,
                                                       String base64Hash) {
        MpinCredentialData cd = new MpinCredentialData(algorithm, hashIterations, length);
        MpinSecretData sd = new MpinSecretData(
                java.util.Base64.getEncoder().encodeToString(salt), base64Hash);

        MpinCredentialModel model = new MpinCredentialModel(cd, sd);
        model.setType(TYPE);
        model.setCreatedDate(Time.currentTimeMillis());
        try {
            model.setCredentialData(JsonSerialization.writeValueAsString(cd));
            model.setSecretData(JsonSerialization.writeValueAsString(sd));
        } catch (IOException e) {
            throw new RuntimeException("Unable to serialise MPIN credential", e);
        }
        return model;
    }

    /** Re-hydrate a credential read back from the store. */
    public static MpinCredentialModel createFromCredentialModel(CredentialModel model) {
        try {
            MpinCredentialData cd =
                    JsonSerialization.readValue(model.getCredentialData(), MpinCredentialData.class);
            MpinSecretData sd =
                    JsonSerialization.readValue(model.getSecretData(), MpinSecretData.class);

            MpinCredentialModel mpin = new MpinCredentialModel(cd, sd);
            mpin.setId(model.getId());
            mpin.setType(model.getType());
            mpin.setCreatedDate(model.getCreatedDate());
            mpin.setUserLabel(model.getUserLabel());
            mpin.setCredentialData(model.getCredentialData());
            mpin.setSecretData(model.getSecretData());
            return mpin;
        } catch (IOException e) {
            throw new RuntimeException("Unable to parse MPIN credential", e);
        }
    }

    public MpinCredentialData getMpinCredentialData() {
        return credentialData;
    }

    public MpinSecretData getMpinSecretData() {
        return secretData;
    }
}
