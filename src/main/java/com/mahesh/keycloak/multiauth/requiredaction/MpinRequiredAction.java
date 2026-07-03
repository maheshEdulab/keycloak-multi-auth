package com.mahesh.keycloak.multiauth.requiredaction;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialModel;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProvider;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProviderFactory;
import com.mahesh.keycloak.multiauth.credential.MpinHash;

/**
 * Hosted "manage MPIN" page, driven by a {@link Mode}: SET (first time),
 * CHANGE (verify current MPIN) or RESET (verify current password). All three
 * run only for an authenticated user, and store the MPIN as a proper credential.
 */
public class MpinRequiredAction implements RequiredActionProvider {

    public enum Mode { SET, CHANGE, RESET }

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
        boolean exists = hasMpin(context.getUser());
        context.challenge(form(context, exists, null));
    }

    @Override
    public void processAction(RequiredActionContext context) {
        MultivaluedMap<String, String> params = context.getHttpRequest().getDecodedFormParameters();
        UserModel user = context.getUser();
        boolean exists = hasMpin(user);

        if (params.containsKey("cancel")) {
            context.success();
            return;
        }

        // Verification for CHANGE / RESET of an existing MPIN.
        if (exists && mode != Mode.SET) {
            if (mode == Mode.CHANGE) {
                String currentMpin = trim(params.getFirst("currentMpin"));
                if (currentMpin == null || !user.credentialManager()
                        .isValid(new UserCredentialModel(null, MpinCredentialModel.TYPE, currentMpin))) {
                    context.challenge(form(context, true, "multiAuthCurrentMpinWrong"));
                    return;
                }
            } else { // RESET
                String currentPassword = params.getFirst("currentPassword");
                if (currentPassword == null || !user.credentialManager()
                        .isValid(UserCredentialModel.password(currentPassword))) {
                    context.challenge(form(context, true, "multiAuthCurrentPasswordWrong"));
                    return;
                }
            }
        }

        String mpin = trim(params.getFirst("mpin"));
        String confirm = trim(params.getFirst("mpinConfirm"));

        if (mpin == null || !mpin.matches("\\d{4,8}")) {
            context.challenge(form(context, exists, "multiAuthMpinInvalidFormat"));
            return;
        }
        if (!mpin.equals(confirm)) {
            context.challenge(form(context, exists, "multiAuthMpinMismatch"));
            return;
        }

        MpinCredentialProvider provider = (MpinCredentialProvider) context.getSession()
                .getProvider(CredentialProvider.class, MpinCredentialProviderFactory.PROVIDER_ID);
        MpinCredentialModel model = MpinHash.encode(mpin, MpinHash.DEFAULT_ITERATIONS, mpin.length());
        provider.createCredential(context.getRealm(), user, model);

        context.success();
    }

    private Response form(RequiredActionContext context, boolean exists, String error) {
        var form = context.form()
                .setAttribute("mpinMode", mode.name().toLowerCase())
                .setAttribute("mpinExists", exists)
                .setAttribute("requireCurrentMpin", exists && mode == Mode.CHANGE)
                .setAttribute("requireCurrentPassword", exists && mode == Mode.RESET);
        if (error != null) {
            form.setError(error);
        }
        return form.createForm(MultiAuthConstants.MPIN_CONFIG_TEMPLATE);
    }

    private boolean hasMpin(UserModel user) {
        return user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE);
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    @Override
    public void close() {
        // Nothing to clean up.
    }
}
