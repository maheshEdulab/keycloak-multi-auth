package com.mahesh.keycloak.multiauth.authenticator;

import java.util.concurrent.TimeUnit;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.actiontoken.verifyemail.VerifyEmailActionToken;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.sessions.AuthenticationSessionCompoundId;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.config.MultiAuthConfig;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialModel;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProvider;
import com.mahesh.keycloak.multiauth.credential.MpinCredentialProviderFactory;
import com.mahesh.keycloak.multiauth.credential.MpinHash;
import com.mahesh.keycloak.multiauth.otp.EmailOtpService;
import com.mahesh.keycloak.multiauth.verifyemail.MultiAuthVerifyEmailActionToken;

/**
 * Single-page authenticator offering three methods on one screen:
 * <ul>
 *   <li><b>Username + Password</b> — delegates to Keycloak's own validation, so
 *       brute-force, lockout, password policies and required actions are all
 *       preserved (via {@link AbstractUsernameFormAuthenticator}).</li>
 *   <li><b>Username + MPIN</b> — validates against the stored MPIN credential.
 *       The same tab also offers <i>Change MPIN</i> (needs the current MPIN) and
 *       <i>Forgot MPIN</i> (verify an emailed OTP, then choose a new MPIN).</li>
 *   <li><b>Email + OTP</b> — emails a one-time code via the configured SMTP. If the
 *       account's email is not verified yet, the tab offers to email a
 *       verification link first (see {@link MultiAuthVerifyEmailActionToken}).</li>
 * </ul>
 *
 * <p>A fresh instance is created per request (see the factory), so the per-request
 * fields below are safe and let {@link #createLoginForm} re-render the same page
 * (with all tabs and state) on every challenge — no page reloads client-side.
 */
public class MultiAuthAuthenticator extends AbstractUsernameFormAuthenticator {

    private static final Logger log = Logger.getLogger(MultiAuthAuthenticator.class);

    /** A new MPIN must be 4 to 8 digits. */
    private static final String MPIN_PATTERN = "\\d{4,8}";

    private MultiAuthConfig config;
    private String activeMethod = MultiAuthConstants.METHOD_PASSWORD;
    private boolean otpSent = false;
    private boolean mpinNotSet = false;
    private int otpCooldownRemaining = 0;
    private boolean emailNotVerified = false;
    private boolean verifyLinkSent = false;
    private int verifyCooldownRemaining = 0;
    private String prefillUsername;
    private String prefillEmail;

    // -----------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        this.config = MultiAuthConfig.from(context.getAuthenticatorConfig());
        this.activeMethod = firstEnabledMethod();

        // Back from the "verify your email" link (same browser): open the Email
        // OTP tab with the address filled in, ready to send a code.
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String verifiedEmail = authSession.getAuthNote(MultiAuthConstants.NOTE_EMAIL_VERIFIED_NOTICE);
        if (verifiedEmail != null) {
            authSession.removeAuthNote(MultiAuthConstants.NOTE_EMAIL_VERIFIED_NOTICE);
            if (config.isEmailOtpEnabled()) {
                this.activeMethod = MultiAuthConstants.METHOD_EMAIL_OTP;
                this.prefillEmail = verifiedEmail;
                context.challenge(createLoginForm(context.form().setSuccess("multiAuthEmailVerifiedNow")));
                return;
            }
        }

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

        // The MPIN tab also hosts the "Change MPIN" and "Forgot MPIN" screens,
        // selected by authAction. No action (or "login") is a normal MPIN login.
        String action = orDefault(form.getFirst(MultiAuthConstants.FIELD_ACTION), "login");
        switch (action) {
            case "change_show" -> context.challenge(mpinChangeForm(context, null, null));
            case "change_submit" -> processMpinChange(context, form);
            case "reset_show" -> {
                this.otpSent = false;
                context.challenge(mpinResetForm(context, null, null));
            }
            case "reset_send" -> resetSendOtp(context, form);
            case "reset_verify" -> resetVerifyAndSet(context, form);
            case "back" -> {
                this.activeMethod = MultiAuthConstants.METHOD_MPIN;
                context.challenge(createLoginForm(context.form()));
            }
            default -> mpinLogin(context, form);
        }
    }

    private void mpinLogin(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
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

    // --- Change MPIN (username + current MPIN + new MPIN) -------------------

    private void processMpinChange(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        String username = trim(form.getFirst(MultiAuthConstants.FIELD_USERNAME));
        String currentMpin = trim(form.getFirst(MultiAuthConstants.FIELD_CURRENT_MPIN));
        String newMpin = trim(form.getFirst(MultiAuthConstants.FIELD_MPIN));
        String confirm = trim(form.getFirst(MultiAuthConstants.FIELD_MPIN_CONFIRM));
        this.prefillUsername = username;

        if (isBlank(username) || isBlank(currentMpin) || isBlank(newMpin)) {
            context.challenge(mpinChangeForm(context, "multiAuthMissingMpin", null));
            return;
        }
        if (!newMpin.matches(MPIN_PATTERN)) {
            context.challenge(mpinChangeForm(context, "multiAuthMpinInvalidFormat", null));
            return;
        }
        if (!newMpin.equals(confirm)) {
            context.challenge(mpinChangeForm(context, "multiAuthMpinMismatch", null));
            return;
        }

        UserModel user = findUser(context, username);
        if (user == null || !user.isEnabled()
                || !user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE)) {
            context.challenge(mpinChangeForm(context, "multiAuthInvalidCredentials", null));
            return;
        }

        CredentialInput current = new UserCredentialModel(null, MpinCredentialModel.TYPE, currentMpin);
        if (!user.credentialManager().isValid(current)) {
            context.challenge(mpinChangeForm(context, "multiAuthCurrentMpinWrong", null));
            return;
        }

        setMpinCredential(context, user, newMpin);
        this.activeMethod = MultiAuthConstants.METHOD_MPIN;
        context.challenge(createLoginForm(context.form().setSuccess("multiAuthMpinChanged")));
    }

    // --- Forgot MPIN (email OTP, then a new MPIN) ----------------------------

    private void resetSendOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        this.otpSent = false;
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(mpinResetForm(context, "multiAuthMissingEmail", null));
            return;
        }

        UserModel user = context.getSession().users().getUserByEmail(context.getRealm(), email);
        if (user == null) {
            context.challenge(mpinResetForm(context, "multiAuthOtpNoAccount", null));
            return;
        }
        if (!user.isEnabled()) {
            context.challenge(mpinResetForm(context, "multiAuthOtpDisabled", null));
            return;
        }

        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        EmailOtpService.SendResult result = otp.sendOtp(context.getAuthenticationSession(), user, false);
        log.infof("MPIN reset OTP for '%s' -> %s", user.getUsername(), result);
        if (result == EmailOtpService.SendResult.EMAIL_FAILED) {
            context.challenge(mpinResetForm(context, "multiAuthOtpEmailFailed", null));
            return;
        }

        this.otpSent = true;
        this.otpCooldownRemaining = config.getOtpResendCooldown();
        context.challenge(mpinResetForm(context, null, "multiAuthOtpSent"));
    }

    private void resetVerifyAndSet(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        this.otpSent = true;
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        String code = trim(form.getFirst(MultiAuthConstants.FIELD_OTP));
        String newMpin = trim(form.getFirst(MultiAuthConstants.FIELD_MPIN));
        String confirm = trim(form.getFirst(MultiAuthConstants.FIELD_MPIN_CONFIRM));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(mpinResetForm(context, "multiAuthMissingEmail", null));
            return;
        }
        UserModel user = context.getSession().users().getUserByEmail(context.getRealm(), email);
        if (user == null) {
            context.challenge(mpinResetForm(context, "multiAuthOtpNoAccount", null));
            return;
        }
        if (isBlank(code)) {
            context.challenge(mpinResetForm(context, "multiAuthMissingOtp", null));
            return;
        }
        if (newMpin == null || !newMpin.matches(MPIN_PATTERN)) {
            context.challenge(mpinResetForm(context, "multiAuthMpinInvalidFormat", null));
            return;
        }
        if (!newMpin.equals(confirm)) {
            context.challenge(mpinResetForm(context, "multiAuthMpinMismatch", null));
            return;
        }

        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        EmailOtpService.VerifyResult result = otp.verify(context.getAuthenticationSession(), user, code);
        log.infof("MPIN reset verify for '%s' -> %s", user.getUsername(), result);
        switch (result) {
            case OK -> {
                setMpinCredential(context, user, newMpin);
                this.otpSent = false;
                this.prefillUsername = user.getUsername();
                this.activeMethod = MultiAuthConstants.METHOD_MPIN;
                context.challenge(createLoginForm(context.form().setSuccess("multiAuthMpinReset")));
            }
            case TOO_MANY_ATTEMPTS -> context.challenge(mpinResetForm(context, "multiAuthOtpTooMany", null));
            case INVALID -> context.challenge(mpinResetForm(context, "multiAuthOtpInvalid", null));
            default -> context.challenge(mpinResetForm(context, "multiAuthOtpExpired", null));
        }
    }

    /** Stores (or replaces) the user's MPIN credential, PBKDF2-hashed. */
    private void setMpinCredential(AuthenticationFlowContext context, UserModel user, String mpin) {
        MpinCredentialProvider provider = (MpinCredentialProvider) context.getSession()
                .getProvider(CredentialProvider.class, MpinCredentialProviderFactory.PROVIDER_ID);
        provider.createCredential(context.getRealm(), user,
                MpinHash.encode(mpin, MpinHash.DEFAULT_ITERATIONS, mpin.length()));
    }

    private Response mpinChangeForm(AuthenticationFlowContext context, String errorKey, String infoKey) {
        LoginFormsProvider form = context.form()
                .setAttribute("mpinLength", config.getMpinLength())
                .setAttribute("prefillUsername", prefillUsername == null ? "" : prefillUsername);
        if (errorKey != null) form.setError(errorKey);
        if (infoKey != null) form.setInfo(infoKey);
        return form.createForm(MultiAuthConstants.MPIN_CHANGE_TEMPLATE);
    }

    private Response mpinResetForm(AuthenticationFlowContext context, String errorKey, String infoKey) {
        LoginFormsProvider form = context.form()
                .setAttribute("mpinLength", config.getMpinLength())
                .setAttribute("otpLength", config.getOtpLength())
                .setAttribute("otpSent", otpSent)
                .setAttribute("otpMaxResend", config.getOtpMaxResend())
                .setAttribute("otpCooldownRemaining", otpCooldownRemaining)
                .setAttribute("prefillEmail", prefillEmail == null ? "" : prefillEmail);
        if (errorKey != null) form.setError(errorKey);
        if (infoKey != null) form.setInfo(infoKey);
        return form.createForm(MultiAuthConstants.MPIN_RESET_TEMPLATE);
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
        } else if ("send_verify".equals(action)) {
            sendVerificationLink(context, form, authSession);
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

        // Tell the user plainly why no code was sent (no account / disabled /
        // email not verified).
        if (user == null) {
            log.warnf("Email OTP: no account for email '%s'", email);
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.challenge(errorForm(context, "multiAuthOtpNoAccount"));
            return;
        }
        if (!user.isEnabled()) {
            log.warnf("Email OTP: user '%s' is disabled", user.getUsername());
            context.challenge(errorForm(context, "multiAuthOtpDisabled"));
            return;
        }
        if (config.isEmailVerifiedOnly() && !user.isEmailVerified()) {
            // Don't dead-end: the page offers to email a verification link.
            log.warnf("Email OTP: user '%s' email not verified", user.getUsername());
            this.emailNotVerified = true;
            this.verifyCooldownRemaining = verifyLinkCooldown(authSession);
            context.challenge(errorForm(context, "multiAuthOtpNotVerified"));
            return;
        }

        EmailOtpService.SendResult result = otp.sendOtp(authSession, user, resend);
        log.infof("Email OTP send for user '%s' (resend=%b) -> %s", user.getUsername(), resend, result);
        switch (result) {
            case EMAIL_FAILED -> {
                context.challenge(errorForm(context, "multiAuthOtpEmailFailed"));
                return;
            }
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
            case SENT -> { /* fall through to the success message */ }
        }

        this.otpSent = true;
        this.otpCooldownRemaining = config.getOtpResendCooldown();
        context.challenge(infoForm(context, "multiAuthOtpSent"));
    }

    // --- Email not verified: send a verification link ------------------------

    /**
     * Emails a signed verification link (realm's standard verify-email template)
     * to the account's address. Opening it marks the email verified; the user then
     * signs in with Email OTP. Rate limited by the OTP resend cooldown and the
     * max-resend count.
     */
    private void sendVerificationLink(AuthenticationFlowContext context, MultivaluedMap<String, String> form,
                                      AuthenticationSessionModel authSession) {
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(errorForm(context, "multiAuthMissingEmail"));
            return;
        }

        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        UserModel user = session.users().getUserByEmail(realm, email);
        if (user == null) {
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.challenge(errorForm(context, "multiAuthOtpNoAccount"));
            return;
        }
        if (!user.isEnabled()) {
            context.challenge(errorForm(context, "multiAuthOtpDisabled"));
            return;
        }
        if (user.isEmailVerified()) {
            context.challenge(infoForm(context, "multiAuthEmailAlreadyVerified"));
            return;
        }

        this.emailNotVerified = true;

        int cooldown = verifyLinkCooldown(authSession);
        if (cooldown > 0) {
            this.verifyLinkSent = true;
            this.verifyCooldownRemaining = cooldown;
            context.challenge(errorForm(context, "multiAuthVerifyLinkCooldown"));
            return;
        }
        int sends = readIntNote(authSession, MultiAuthConstants.NOTE_VERIFY_SENDS);
        if (sends > config.getOtpMaxResend()) {
            this.verifyLinkSent = true;
            context.challenge(errorForm(context, "multiAuthVerifyLinkMax"));
            return;
        }

        int now = Time.currentTime();
        int lifespan = realm.getActionTokenGeneratedByUserLifespan(VerifyEmailActionToken.TOKEN_TYPE);
        String clientId = authSession.getClient().getClientId();
        MultiAuthVerifyEmailActionToken token = new MultiAuthVerifyEmailActionToken(
                user.getId(), now + lifespan,
                AuthenticationSessionCompoundId.fromAuthSession(authSession).getEncodedId(),
                user.getEmail(), clientId);
        UriInfo uriInfo = context.getUriInfo();
        String link = Urls.actionTokenBuilder(uriInfo.getBaseUri(), token.serialize(session, realm, uriInfo),
                        clientId, authSession.getTabId(), AuthenticationProcessor.getClientData(session, authSession))
                .build(realm.getName())
                .toString();

        try {
            session.getProvider(EmailTemplateProvider.class)
                    .setRealm(realm)
                    .setUser(user)
                    .setAuthenticationSession(authSession)
                    .sendVerifyEmail(link, TimeUnit.SECONDS.toMinutes(lifespan));
        } catch (EmailException e) {
            log.warnf("Failed to send verification link to user '%s': %s", user.getUsername(), e.getMessage());
            context.getEvent().clone().event(EventType.SEND_VERIFY_EMAIL).user(user)
                    .detail(Details.EMAIL, user.getEmail()).error(Errors.EMAIL_SEND_FAILED);
            context.challenge(errorForm(context, "multiAuthOtpEmailFailed"));
            return;
        }

        authSession.setAuthNote(MultiAuthConstants.NOTE_VERIFY_LAST_SENT, String.valueOf(now));
        authSession.setAuthNote(MultiAuthConstants.NOTE_VERIFY_SENDS, String.valueOf(sends + 1));
        context.getEvent().clone().event(EventType.SEND_VERIFY_EMAIL).user(user)
                .detail(Details.EMAIL, user.getEmail()).success();
        log.infof("Verification link sent to user '%s'", user.getUsername());

        this.verifyLinkSent = true;
        this.verifyCooldownRemaining = config.getOtpResendCooldown();
        context.challenge(createLoginForm(context.form().setSuccess("multiAuthVerifyLinkSent")));
    }

    /** Seconds until another verification link may be sent (0 = now). */
    private int verifyLinkCooldown(AuthenticationSessionModel authSession) {
        String lastSent = authSession.getAuthNote(MultiAuthConstants.NOTE_VERIFY_LAST_SENT);
        if (lastSent == null) {
            return 0;
        }
        try {
            int elapsed = Time.currentTime() - Integer.parseInt(lastSent);
            return Math.max(0, config.getOtpResendCooldown() - elapsed);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static int readIntNote(AuthenticationSessionModel authSession, String note) {
        String value = authSession.getAuthNote(note);
        if (value == null) {
            return 0;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return 0;
        }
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
        form.setAttribute("emailNotVerified", emailNotVerified);
        form.setAttribute("verifyLinkSent", verifyLinkSent);
        form.setAttribute("verifyCooldownRemaining", verifyCooldownRemaining);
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
                    // Keycloak 26.7+: last arg = auth categories; null always counts the failure.
                    .failedLogin(realm, user, context.getConnection(), context.getUriInfo(), null);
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
