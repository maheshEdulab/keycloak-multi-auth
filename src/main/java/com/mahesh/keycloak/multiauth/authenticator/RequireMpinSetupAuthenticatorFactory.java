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

/** Registers {@link RequireMpinSetupAuthenticator} ("Require MPIN Setup"). */
public class RequireMpinSetupAuthenticatorFactory implements AuthenticatorFactory {

    private static final RequireMpinSetupAuthenticator SINGLETON = new RequireMpinSetupAuthenticator();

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
        return MultiAuthConstants.REQUIRE_MPIN_SETUP_ID;
    }

    @Override
    public String getDisplayType() {
        return "Require MPIN Setup";
    }

    @Override
    public String getHelpText() {
        return "Forces a user who has no MPIN to create one (Set MPIN) right after login. "
                + "Place it AFTER the login step.";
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
