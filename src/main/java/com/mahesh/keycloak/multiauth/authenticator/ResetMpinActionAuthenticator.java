package com.mahesh.keycloak.multiauth.authenticator;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Step for the reset-credentials ("forgot") flow: once the user's identity has
 * been verified, always queue "Set MPIN" so they choose a new MPIN, replacing
 * the forgotten one.
 */
public class ResetMpinActionAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(ResetMpinActionAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user != null) {
            boolean alreadyQueued = user.getRequiredActionsStream()
                    .anyMatch(MultiAuthConstants.RA_SET_MPIN::equals);
            if (!alreadyQueued) {
                user.addRequiredAction(MultiAuthConstants.RA_SET_MPIN);
                log.debugf("Queued MPIN reset for user '%s'", user.getUsername());
            }
        }
        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // No form: everything happens in authenticate().
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
