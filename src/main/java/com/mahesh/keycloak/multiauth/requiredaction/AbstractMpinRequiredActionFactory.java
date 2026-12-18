package com.mahesh.keycloak.multiauth.requiredaction;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Shared plumbing for the Set / Change / Reset MPIN required-action factories.
 */
public abstract class AbstractMpinRequiredActionFactory implements RequiredActionFactory {

    protected abstract MpinRequiredAction.Mode mode();

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return new MpinRequiredAction(mode());
    }

    @Override
    public boolean isOneTimeAction() {
        return true;
    }

    /**
     * Exposes Keycloak's standard "Maximum Age of Authentication" setting, so an
     * application-initiated MPIN change (kc_action) forces a recent login —
     * same protection as Update Password.
     */
    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return MAX_AUTH_AGE_CONFIG_PROPERTIES;
    }

    @Override
    public void init(Config.Scope config) {
        // No global configuration.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-init work.
    }

    @Override
    public void close() {
        // Nothing to clean up.
    }
}
