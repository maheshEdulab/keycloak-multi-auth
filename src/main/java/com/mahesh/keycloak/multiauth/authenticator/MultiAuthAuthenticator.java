package com.mahesh.keycloak.multiauth.authenticator;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.credential.CredentialInput;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.config.MultiAuthConfig;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialModel;
import com.mahesh.keycloak.multiauth.otp.EmailOtpService;

/**
 * Single-page authenticator offering three methods on one screen:
 * <ul>
 *   <li><b>Username + Password</b> — delegates to Keycloak's own validation, so
 *       brute-force, lockout, password policies and required actions are all
 *       preserved (via {@link AbstractUsernameFormAuthenticator}).</li>
 *   <li><b>Username + MPIN</b> — validates against the stored MPIN credential.</li>
 *   <li><b>Email + OTP</b> — emails a one-time code via the configured SMTP.</li>
 * </ul>
 *
 * <p>A fresh instance is created per request (see the factory), so the per-request
 * fields below are safe and let {@link #createLoginForm} re-render the same page
 * (with all tabs and state) on every challenge — no page reloads client-side.
 */
public class MultiAuthAuthenticator extends AbstractUsernameFormAuthenticator {

    private static final Logger log = Logger.getLogger(MultiAuthAuthenticator.class);

    private MultiAuthConfig config;
    private String activeMethod = MultiAuthConstants.METHOD_PASSWORD;
    private boolean otpSent = false;
    private boolean mpinNotSet = false;
    private int otpCooldownRemaining = 0;
    private String prefillUsername;
    private String prefillEmail;

    // -----------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        this.config = MultiAuthConfig.from(context.getAuthenticatorConfig());
        this.activeMethod = firstEnabledMethod();
        context.challenge(createLoginForm(context.form()));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        this.config = MultiAuthConfig.from(context.getAuthenticatorConfig());
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();

        String method = orDefault(form.getFirst(MultiAuthConstants.FIELD_METHOD), MultiAuthConstants.METHOD_PASSWORD);
        this.activeMethod = method;

        switch (method) {
            case MultiAuthConstants.METHOD_PASSWORD -> handlePassword(context, form);
            case MultiAuthConstants.METHOD_MPIN -> handleMpin(context, form);
            case MultiAuthConstants.METHOD_EMAIL_OTP -> handleEmailOtp(context, form);
            default -> context.challenge(errorForm(context, "multiAuthMethodInvalid"));
        }
    }

    // -----------------------------------------------------------------------
    // 1) Username + Password
    // -----------------------------------------------------------------------

    private void handlePassword(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        if (!config.isPasswordEnabled()) {
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }
        // Delegates the full flow: user lookup, brute-force, password policy,
        // disabled checks, event logging. It challenges via createLoginForm on
        // failure (which re-renders our page), and sets the user on success.
        if (validateUserAndPassword(context, form)) {
            context.success();
        }
    }

    // -----------------------------------------------------------------------
    // 2) Username + MPIN
    // -----------------------------------------------------------------------

    private void handleMpin(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        if (!config.isMpinEnabled()) {
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }

        String username = trim(form.getFirst(MultiAuthConstants.FIELD_USERNAME));
        String mpin = trim(form.getFirst(MultiAuthConstants.FIELD_MPIN));
        this.prefillUsername = username;

        if (isBlank(username) || isBlank(mpin)) {
            context.challenge(errorForm(context, "multiAuthMissingMpin"));
            return;
        }

        UserModel user = findUser(context, username);
        if (user == null) {
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.forceChallenge(errorForm(context, "multiAuthInvalidCredentials"));
            return;
        }
        if (!enabledUser(context, user)) {
            return; // enabledUser has already challenged (disabled / brute-force)
        }

        // MPIN not set: guide the user instead of failing.
        if (!user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE)) {
            this.mpinNotSet = true;
            context.challenge(errorForm(context, "multiAuthMpinNotSet"));
            return;
        }

        CredentialInput input = new UserCredentialModel(null, MpinCredentialModel.TYPE, mpin);
        if (!user.credentialManager().isValid(input)) {
            recordBruteForce(context, user);
            context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                    errorForm(context, "multiAuthInvalidMpin"));
            return;
        }

        context.setUser(user);
        context.success();
    }

    // -----------------------------------------------------------------------
    // 3) Email + OTP
    // -----------------------------------------------------------------------

    private void handleEmailOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        if (!config.isEmailOtpEnabled()) {
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        String action = orDefault(form.getFirst(MultiAuthConstants.FIELD_ACTION), "send");

        if ("verify".equals(action)) {
            verifyEmailOtp(context, form, otp, authSession);
        } else {
            sendEmailOtp(context, form, otp, authSession, "resend".equals(action));
        }
    }

    private void sendEmailOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form,
                              EmailOtpService otp, AuthenticationSessionModel authSession, boolean resend) {
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(errorForm(context, "multiAuthMissingEmail"));
            return;
        }

        RealmModel realm = context.getRealm();
        UserModel user = context.getSession().users().getUserByEmail(realm, email);

        // Don't reveal whether the email exists — always claim it was sent, but
        // only actually send to a valid, enabled (and optionally verified) user.
        if (user == null) {
            log.warnf("Email OTP: no user found for email '%s' (showing generic sent message)", email);
        } else if (!user.isEnabled()) {
            log.warnf("Email OTP: user '%s' is disabled; not sending", user.getUsername());
        } else if (config.isEmailVerifiedOnly() && !user.isEmailVerified()) {
            log.warnf("Email OTP: user '%s' email not verified and verified-only is on; not sending. "
                    + "Verify the email or turn off 'Email OTP only for verified emails'.", user.getUsername());
        }

        if (user != null && user.isEnabled()
                && (!config.isEmailVerifiedOnly() || user.isEmailVerified())) {
            EmailOtpService.SendResult result = otp.sendOtp(authSession, user, resend);
            log.infof("Email OTP send for user '%s' (resend=%b) -> %s", user.getUsername(), resend, result);
            switch (result) {
                case COOLDOWN -> {
                    this.otpSent = true;
                    this.otpCooldownRemaining = otp.remainingCooldown(authSession);
                    context.challenge(errorForm(context, "multiAuthOtpCooldown"));
                    return;
                }
                case MAX_RESEND -> {
                    this.otpSent = true;
                    context.challenge(errorForm(context, "multiAuthOtpMaxResend"));
                    return;
                }
                case EMAIL_FAILED -> {
                    context.challenge(errorForm(context, "multiAuthOtpEmailFailed"));
                    return;
                }
                case SENT -> { /* fall through to generic success message */ }
            }
        }

        this.otpSent = true;
        this.otpCooldownRemaining = config.getOtpResendCooldown();
        context.challenge(infoForm(context, "multiAuthOtpSent"));
    }

    private void verifyEmailOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form,
                                EmailOtpService otp, AuthenticationSessionModel authSession) {
        this.otpSent = true;
        this.otpCooldownRemaining = otp.remainingCooldown(authSession);

        String code = trim(form.getFirst(MultiAuthConstants.FIELD_OTP));
        String userId = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_USER);
        if (userId == null) {
            this.otpSent = false;
            context.challenge(errorForm(context, "multiAuthOtpExpired"));
            return;
        }
        UserModel user = context.getSession().users().getUserById(context.getRealm(), userId);
        if (user == null) {
            this.otpSent = false;
            context.challenge(errorForm(context, "multiAuthInvalidCredentials"));
            return;
        }
        if (isBlank(code)) {
            context.challenge(errorForm(context, "multiAuthMissingOtp"));
            return;
        }

        EmailOtpService.VerifyResult result = otp.verify(authSession, user, code);
        log.infof("Email OTP verify for user '%s' -> %s", user.getUsername(), result);
        switch (result) {
            case OK -> {
                context.setUser(user);
                context.success();
            }
            case EXPIRED, NO_OTP, WRONG_USER -> {
                this.otpSent = false;
                context.challenge(errorForm(context, "multiAuthOtpExpired"));
            }
            case TOO_MANY_ATTEMPTS -> {
                this.otpSent = false;
                recordBruteForce(context, user);
                context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                        errorForm(context, "multiAuthOtpTooMany"));
            }
            case INVALID -> {
                context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                        errorForm(context, "multiAuthOtpInvalid"));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Form rendering — every challenge re-renders the same SPA page
    // -----------------------------------------------------------------------

    @Override
    protected Response createLoginForm(LoginFormsProvider form) {
        decorate(form);
        return form.createForm(MultiAuthConstants.LOGIN_TEMPLATE);
    }

    @Override
    protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
        return "multiAuthInvalidCredentials";
    }

    private Response errorForm(AuthenticationFlowContext context, String messageKey) {
        return createLoginForm(context.form().setError(messageKey));
    }

    private Response infoForm(AuthenticationFlowContext context, String messageKey) {
        return createLoginForm(context.form().setInfo(messageKey));
    }

    private void decorate(LoginFormsProvider form) {
        form.setAttribute("enablePassword", config.isPasswordEnabled());
        form.setAttribute("enableMpin", config.isMpinEnabled());
        form.setAttribute("enableEmailOtp", config.isEmailOtpEnabled());
        form.setAttribute("mpinLength", config.getMpinLength());
        form.setAttribute("otpLength", config.getOtpLength());
        form.setAttribute("otpResendCooldown", config.getOtpResendCooldown());
        form.setAttribute("otpMaxResend", config.getOtpMaxResend());
        form.setAttribute("activeMethod", activeMethod);
        form.setAttribute("otpSent", otpSent);
        form.setAttribute("mpinNotSet", mpinNotSet);
        form.setAttribute("otpCooldownRemaining", otpCooldownRemaining);
        form.setAttribute("prefillUsername", prefillUsername == null ? "" : prefillUsername);
        form.setAttribute("prefillEmail", prefillEmail == null ? "" : prefillEmail);
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private String firstEnabledMethod() {
        if (config.isPasswordEnabled()) return MultiAuthConstants.METHOD_PASSWORD;
        if (config.isMpinEnabled()) return MultiAuthConstants.METHOD_MPIN;
        if (config.isEmailOtpEnabled()) return MultiAuthConstants.METHOD_EMAIL_OTP;
        return MultiAuthConstants.METHOD_PASSWORD;
    }

    private UserModel findUser(AuthenticationFlowContext context, String identifier) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        UserModel user = session.users().getUserByUsername(realm, identifier);
        if (user == null && realm.isLoginWithEmailAllowed() && identifier.contains("@")) {
            user = session.users().getUserByEmail(realm, identifier);
        }
        return user;
    }

    private void recordBruteForce(AuthenticationFlowContext context, UserModel user) {
        RealmModel realm = context.getRealm();
        if (realm.isBruteForceProtected()) {
            context.getSession().getProvider(BruteForceProtector.class)
                    .failedLogin(realm, user, context.getConnection(), context.getUriInfo());
        }
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // Nothing to add here.
    }
}
