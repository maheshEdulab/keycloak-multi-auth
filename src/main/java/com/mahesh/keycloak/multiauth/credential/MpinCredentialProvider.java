package com.mahesh.keycloak.multiauth.credential;

import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialInputValidator;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialTypeMetadata;
import org.keycloak.credential.CredentialTypeMetadataContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Stores and validates MPIN credentials through Keycloak's standard credential
 * store, so MPINs appear in the account console and behave like any other
 * credential (list, delete, required-action managed).
 */
public class MpinCredentialProvider
        implements CredentialProvider<MpinCredentialModel>, CredentialInputValidator {

    private final KeycloakSession session;

    public MpinCredentialProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getType() {
        return MpinCredentialModel.TYPE;
    }

    @Override
    public CredentialModel createCredential(RealmModel realm, UserModel user,
                                            MpinCredentialModel credentialModel) {
        if (credentialModel.getCreatedDate() == null) {
            credentialModel.setCreatedDate(Time.currentTimeMillis());
        }
        // One MPIN per user: replace any existing one.
        user.credentialManager()
                .getStoredCredentialsByTypeStream(getType())
                .map(CredentialModel::getId)
                .toList()
                .forEach(id -> user.credentialManager().removeStoredCredentialById(id));

        return user.credentialManager().createStoredCredential(credentialModel);
    }

    @Override
    public boolean deleteCredential(RealmModel realm, UserModel user, String credentialId) {
        return user.credentialManager().removeStoredCredentialById(credentialId);
    }

    @Override
    public MpinCredentialModel getCredentialFromModel(CredentialModel model) {
        return MpinCredentialModel.createFromCredentialModel(model);
    }

    @Override
    public CredentialTypeMetadata getCredentialTypeMetadata(CredentialTypeMetadataContext ctx) {
        return CredentialTypeMetadata.builder()
                .type(getType())
                .category(CredentialTypeMetadata.Category.BASIC_AUTHENTICATION)
                .displayName("mpin-display-name")
                .helpText("mpin-help-text")
                .createAction(MultiAuthConstants.RA_SET_MPIN)
                .updateAction(MultiAuthConstants.RA_CHANGE_MPIN)
                .removeable(true)
                .build(session);
    }

    @Override
    public boolean supportsCredentialType(String credentialType) {
        return getType().equals(credentialType);
    }

    @Override
    public boolean isConfiguredFor(RealmModel realm, UserModel user, String credentialType) {
        if (!supportsCredentialType(credentialType)) {
            return false;
        }
        return user.credentialManager().getStoredCredentialsByTypeStream(getType()).findAny().isPresent();
    }

    @Override
    public boolean isValid(RealmModel realm, UserModel user, CredentialInput input) {
        if (!supportsCredentialType(input.getType()) || input.getChallengeResponse() == null) {
            return false;
        }
        String raw = input.getChallengeResponse();
        return user.credentialManager()
                .getStoredCredentialsByTypeStream(getType())
                .map(this::getCredentialFromModel)
                .anyMatch(model -> MpinHash.verify(raw, model));
    }
}
