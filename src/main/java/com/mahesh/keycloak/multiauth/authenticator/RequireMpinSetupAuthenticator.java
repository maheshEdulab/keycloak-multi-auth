package com.mahesh.keycloak.multiauth.authenticator;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialModel;

/**
 * Post-login step: if the signed-in user has no MPIN yet, queue the
 * "Set MPIN" required action so they must create one before entering the app.
 * Never blocks the login itself. Place it AFTER the login step in the flow.
 */
public class RequireMpinSetupAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(RequireMpinSetupAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user != null && !user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE)) {
            boolean alreadyQueued = user.getRequiredActionsStream()
                    .anyMatch(MultiAuthConstants.RA_SET_MPIN::equals);
            if (!alreadyQueued) {
                user.addRequiredAction(MultiAuthConstants.RA_SET_MPIN);
                log.debugf("Queued MPIN setup for user '%s'", user.getUsername());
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
