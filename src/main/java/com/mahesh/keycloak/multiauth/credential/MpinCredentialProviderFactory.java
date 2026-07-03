package com.mahesh.keycloak.multiauth.credential;

import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialProviderFactory;
import org.keycloak.models.KeycloakSession;

/**
 * Factory for {@link MpinCredentialProvider}. Registered via
 * {@code META-INF/services/org.keycloak.credential.CredentialProviderFactory}.
 */
public class MpinCredentialProviderFactory implements CredentialProviderFactory<MpinCredentialProvider> {

    public static final String PROVIDER_ID = "multi-auth-mpin";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public CredentialProvider<?> create(KeycloakSession session) {
        return new MpinCredentialProvider(session);
    }
}
