package com.mahesh.keycloak.multiauth.requiredaction;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.Constants;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialModel;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProvider;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProviderFactory;
import com.mahesh.keycloak.multiauth.credential.MpinHash;
import com.mahesh.keycloak.multiauth.credential.MpinPolicy;

/**
 * Hosted "manage MPIN" page, driven by a {@link Mode}: SET (first time),
 * CHANGE (verify current MPIN) or RESET (verify current password). All three
 * run only for an authenticated user, and store the MPIN as a proper credential.
 *
 * <p>Security: wrong current MPIN / password entries count toward the realm's
 * brute-force lockout and end the login after {@link #MAX_FAILURES}; and when an
 * application starts SET (kc_action) for a user who already has an MPIN, the
 * current MPIN is required — an existing MPIN is only replaced without it when
 * the action was queued for the user (e.g. after a verified "forgot MPIN").
 */
public class MpinRequiredAction implements RequiredActionProvider {

    public enum Mode { SET, CHANGE, RESET }

    static final int MAX_FAILURES = 5;

    private final Mode mode;

    public MpinRequiredAction(Mode mode) {
        this.mode = mode;
    }

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        // Added explicitly (admin / credential action / default action).
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        context.challenge(form(context, null));
    }

    @Override
    public void processAction(RequiredActionContext context) {
        MultivaluedMap<String, String> params = context.getHttpRequest().getDecodedFormParameters();
        UserModel user = context.getUser();
        boolean exists = hasMpin(user);

        if (params.containsKey("cancel") && exists) {
            context.success();
            return;
        }

        // Verification before replacing an existing MPIN.
        if (requireCurrentMpin(context, exists)) {
            String currentMpin = trim(params.getFirst("currentMpin"));
            if (currentMpin == null || !user.credentialManager()
                    .isValid(new UserCredentialModel(null, MpinCredentialModel.TYPE, currentMpin))) {
                failedVerification(context, "multiAuthCurrentMpinWrong");
                return;
            }
        } else if (requireCurrentPassword(exists)) {
            String currentPassword = params.getFirst("currentPassword");
            if (currentPassword == null || !user.credentialManager()
                    .isValid(UserCredentialModel.password(currentPassword))) {
                failedVerification(context, "multiAuthCurrentPasswordWrong");
                return;
            }
        }

        String mpin = trim(params.getFirst("mpin"));
        String confirm = trim(params.getFirst("mpinConfirm"));
        String policyError = MpinPolicy.validate(mpin, confirm);
        if (policyError != null) {
            context.challenge(form(context, policyError));
            return;
        }

        MpinCredentialProvider provider = (MpinCredentialProvider) context.getSession()
                .getProvider(CredentialProvider.class, MpinCredentialProviderFactory.PROVIDER_ID);
        MpinCredentialModel model = MpinHash.encode(mpin, MpinHash.DEFAULT_ITERATIONS, mpin.length());
        provider.createCredential(context.getRealm(), user, model);

        context.getAuthenticationSession().removeAuthNote(MultiAuthConstants.NOTE_RA_FAILURES);
        context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(user)
                .detail(Details.CREDENTIAL_TYPE, MpinCredentialModel.TYPE).success();
        context.success();
    }

    /** A wrong current MPIN / password: count it, and stop after too many. */
    private void failedVerification(RequiredActionContext context, String errorKey) {
        UserModel user = context.getUser();
        RealmModel realm = context.getRealm();
        if (realm.isBruteForceProtected()) {
            context.getSession().getProvider(BruteForceProtector.class)
                    .failedLogin(realm, user, context.getConnection(), context.getUriInfo(), null);
        }
        context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(user)
                .detail(Details.CREDENTIAL_TYPE, MpinCredentialModel.TYPE)
                .error(Errors.INVALID_USER_CREDENTIALS);

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        int failures = parse(authSession.getAuthNote(MultiAuthConstants.NOTE_RA_FAILURES)) + 1;
        authSession.setAuthNote(MultiAuthConstants.NOTE_RA_FAILURES, String.valueOf(failures));
        if (failures >= MAX_FAILURES) {
            authSession.removeAuthNote(MultiAuthConstants.NOTE_RA_FAILURES);
            context.failure(Errors.INVALID_USER_CREDENTIALS);
            return;
        }
        context.challenge(form(context, errorKey, MAX_FAILURES - failures));
    }

    private Response form(RequiredActionContext context, String error, Object... params) {
        boolean exists = hasMpin(context.getUser());
        var form = context.form()
                .setAttribute("mpinMode", mode.name().toLowerCase())
                .setAttribute("mpinExists", exists)
                .setAttribute("requireCurrentMpin", requireCurrentMpin(context, exists))
                .setAttribute("requireCurrentPassword", requireCurrentPassword(exists) && !requireCurrentMpin(context, exists));
        if (error != null) {
            form.setError(error, params);
        }
        return form.createForm(MultiAuthConstants.MPIN_CONFIG_TEMPLATE);
    }

    private boolean requireCurrentMpin(RequiredActionContext context, boolean exists) {
        if (!exists) {
            return false;
        }
        if (mode == Mode.CHANGE) {
            return true;
        }
        // SET started by an application (kc_action) must not silently replace an MPIN.
        return mode == Mode.SET && isAppInitiated(context);
    }

    private boolean requireCurrentPassword(boolean exists) {
        return exists && mode == Mode.RESET;
    }

    private static boolean isAppInitiated(RequiredActionContext context) {
        return context.getAuthenticationSession().getClientNote(Constants.KC_ACTION) != null;
    }

    private boolean hasMpin(UserModel user) {
        return user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE);
    }

    private static int parse(String value) {
        try {
            return value == null ? 0 : Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    @Override
    public void close() {
        // Nothing to clean up.
    }
}
