package com.mahesh.keycloak.multiauth.requiredaction;

import org.keycloak.Config;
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
