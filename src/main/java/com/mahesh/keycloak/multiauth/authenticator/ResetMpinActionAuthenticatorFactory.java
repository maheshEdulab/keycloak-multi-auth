package com.mahesh.keycloak.multiauth.authenticator;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/** Registers {@link ResetMpinActionAuthenticator} ("Reset MPIN Action"). */
public class ResetMpinActionAuthenticatorFactory implements AuthenticatorFactory {

    private static final ResetMpinActionAuthenticator SINGLETON = new ResetMpinActionAuthenticator();

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON; // stateless
    }

    @Override
    public String getId() {
        return MultiAuthConstants.RESET_MPIN_ACTION_ID;
    }

    @Override
    public String getDisplayType() {
        return "Reset MPIN Action";
    }

    @Override
    public String getHelpText() {
        return "For the reset-credentials flow: after identity is verified, requires the user "
                + "to set a new MPIN (overwrites the forgotten one).";
    }

    @Override
    public String getReferenceCategory() {
        return MultiAuthConstants.MPIN_CREDENTIAL_TYPE;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
