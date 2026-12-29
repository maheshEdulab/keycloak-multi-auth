package com.mahesh.keycloak.multiauth.authenticator;

import java.util.Set;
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
import com.mahesh.keycloak.multiauth.credential.MpinPolicy;
import com.mahesh.keycloak.multiauth.otp.EmailOtpService;
import com.mahesh.keycloak.multiauth.otp.EmailOtpService.Purpose;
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
 * <p><b>Security.</b> Every secret check (password, MPIN, current MPIN, OTP) is
 * refused while the account is locked by the realm's brute-force detection and
 * records a failure when wrong, so guessing is bounded across sessions. OTPs are
 * bound to a user and a purpose, sends are rate limited per login attempt and per
 * user, and the "verified email only" rule applies to every OTP that is sent.
 *
 * <p>A fresh instance is created per request (see the factory), so the per-request
 * fields below are safe and let {@link #createLoginForm} re-render the same page
 * (with all tabs and state) on every challenge — no page reloads client-side.
 */
public class MultiAuthAuthenticator extends AbstractUsernameFormAuthenticator {

    private static final Logger log = Logger.getLogger(MultiAuthAuthenticator.class);

    private static final Set<String> METHODS = Set.of(
            MultiAuthConstants.METHOD_PASSWORD, MultiAuthConstants.METHOD_MPIN, MultiAuthConstants.METHOD_EMAIL_OTP);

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

        // Only known methods are accepted (the value is also rendered back into the page).
        String method = orDefault(form.getFirst(MultiAuthConstants.FIELD_METHOD), MultiAuthConstants.METHOD_PASSWORD);
        if (!METHODS.contains(method)) {
            this.activeMethod = firstEnabledMethod();
            context.challenge(errorForm(context, "multiAuthMethodInvalid"));
            return;
        }
        this.activeMethod = method;

        switch (method) {
            case MultiAuthConstants.METHOD_PASSWORD -> handlePassword(context, form);
            case MultiAuthConstants.METHOD_MPIN -> handleMpin(context, form);
            default -> handleEmailOtp(context, form);
        }
    }

    // -----------------------------------------------------------------------
    // 1) Username + Password
    // -----------------------------------------------------------------------

    private void handlePassword(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        if (!config.isPasswordEnabled()) {
            this.activeMethod = firstEnabledMethod();
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }
        String username = trim(form.getFirst(MultiAuthConstants.FIELD_USERNAME));
        this.prefillUsername = username;
        if (isBlank(username) || isBlank(form.getFirst(MultiAuthConstants.FIELD_PASSWORD))) {
            context.challenge(errorForm(context, "multiAuthMissingPassword"));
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
            this.activeMethod = firstEnabledMethod();
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }

        // The MPIN tab also hosts the "Change MPIN" and "Forgot MPIN" screens,
        // selected by authAction. No action (or "login") is a normal MPIN login.
        String action = orDefault(form.getFirst(MultiAuthConstants.FIELD_ACTION), "login");
        switch (action) {
            case "change_show" -> context.challenge(mpinChangeForm(context, null));
            case "change_submit" -> processMpinChange(context, form);
            case "reset_show", "reset_send", "reset_verify" -> {
                // "Forgot MPIN" follows the realm's "Forgot password" switch — enforced
                // here, not only by hiding the link.
                if (!context.getRealm().isResetPasswordAllowed()) {
                    context.challenge(errorForm(context, "multiAuthResetMpinDisabled"));
                } else if ("reset_show".equals(action)) {
                    context.challenge(mpinResetForm(context, null, null));
                } else if ("reset_send".equals(action)) {
                    resetSendOtp(context, form);
                } else {
                    resetVerifyAndSet(context, form);
                }
            }
            case "back" -> context.challenge(createLoginForm(context.form()));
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
            // Same message as a wrong MPIN, so usernames can't be probed here.
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.forceChallenge(errorForm(context, "multiAuthInvalidMpin"));
            return;
        }
        if (!enabledUser(context, user)) {
            return; // enabledUser has already challenged (disabled / brute-force)
        }

        // MPIN not set: return the same generic error as unknown user / wrong MPIN
        // so the MPIN login tab cannot be used to enumerate valid usernames.
        if (!user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE)) {
            context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
            context.forceChallenge(errorForm(context, "multiAuthInvalidMpin"));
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
            context.challenge(mpinChangeForm(context, "multiAuthMissingMpinChange"));
            return;
        }
        Integer exactLength = config.getConfiguredMpinLength();
        String policyError = MpinPolicy.validate(newMpin, confirm, exactLength);
        if (policyError != null) {
            if (exactLength != null) {
                context.challenge(mpinChangeForm(context, policyError, exactLength));
            } else {
                context.challenge(mpinChangeForm(context, policyError));
            }
            return;
        }

        // One generic answer for "no such user", "no MPIN" and "wrong MPIN", so this
        // screen can't be used to discover accounts.
        UserModel user = findUser(context, username);
        if (user == null || !user.credentialManager().isConfiguredFor(MpinCredentialModel.TYPE)) {
            context.getEvent().event(EventType.UPDATE_CREDENTIAL).error(Errors.INVALID_USER_CREDENTIALS);
            context.challenge(mpinChangeForm(context, "multiAuthChangeMpinInvalid"));
            return;
        }
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            context.challenge(mpinChangeForm(context, blocked));
            return;
        }

        CredentialInput current = new UserCredentialModel(null, MpinCredentialModel.TYPE, currentMpin);
        if (!user.credentialManager().isValid(current)) {
            // Counts toward the realm's brute-force lockout, like a failed login.
            recordBruteForce(context, user);
            context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(user)
                    .error(Errors.INVALID_USER_CREDENTIALS);
            context.challenge(mpinChangeForm(context, "multiAuthChangeMpinInvalid"));
            return;
        }

        setMpinCredential(context, user, newMpin);
        context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(user)
                .detail(Details.CREDENTIAL_TYPE, MpinCredentialModel.TYPE).success();
        this.activeMethod = MultiAuthConstants.METHOD_MPIN;
        context.challenge(createLoginForm(context.form().setSuccess("multiAuthMpinChanged")));
    }

    // --- Forgot MPIN (email OTP, then a new MPIN) ----------------------------

    private void resetSendOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(mpinResetForm(context, "multiAuthMissingEmail", null));
            return;
        }

        UserModel user = context.getSession().users().getUserByEmail(context.getRealm(), email);
        if (user == null) {
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.challenge(mpinResetForm(context, "multiAuthOtpNoAccount", null));
            return;
        }
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            context.challenge(mpinResetForm(context, blocked, null));
            return;
        }
        // Same rule as Email OTP login: never send a code to an unverified address.
        if (config.isEmailVerifiedOnly() && !user.isEmailVerified()) {
            context.challenge(mpinResetForm(context, "multiAuthResetNeedsVerifiedEmail", null));
            return;
        }

        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        EmailOtpService.SendResult result = otp.sendOtp(authSession, user, Purpose.MPIN_RESET);
        log.debugf("MPIN reset OTP for user '%s' -> %s", user.getUsername(), result);
        this.otpCooldownRemaining = otp.remainingCooldown(authSession);
        switch (result) {
            case SENT -> {
                this.otpSent = true;
                context.challenge(mpinResetForm(context, null, "multiAuthOtpSent"));
            }
            case COOLDOWN -> {
                this.otpSent = hasPendingOtp(authSession);
                context.challenge(mpinResetForm(context, "multiAuthOtpCooldown", null));
            }
            case MAX_RESEND -> {
                this.otpSent = hasPendingOtp(authSession);
                context.challenge(mpinResetForm(context, "multiAuthOtpMaxResend", null));
            }
            default -> context.challenge(mpinResetForm(context, "multiAuthOtpEmailFailed", null));
        }
    }

    private void resetVerifyAndSet(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        this.otpSent = true;
        this.otpCooldownRemaining = otp.remainingCooldown(authSession);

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
            this.otpSent = false;
            context.challenge(mpinResetForm(context, "multiAuthOtpNoAccount", null));
            return;
        }
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            context.challenge(mpinResetForm(context, blocked, null));
            return;
        }
        if (isBlank(code)) {
            context.challenge(mpinResetForm(context, "multiAuthMissingOtp", null));
            return;
        }
        Integer exactLength = config.getConfiguredMpinLength();
        String policyError = MpinPolicy.validate(newMpin, confirm, exactLength);
        if (policyError != null) {
            if (exactLength != null) {
                context.challenge(mpinResetForm(context, policyError, null, exactLength));
            } else {
                context.challenge(mpinResetForm(context, policyError, null));
            }
            return;
        }

        EmailOtpService.VerifyResult result = otp.verify(authSession, user, code, Purpose.MPIN_RESET);
        log.debugf("MPIN reset verify for user '%s' -> %s", user.getUsername(), result);
        switch (result) {
            case OK -> {
                setMpinCredential(context, user, newMpin);
                context.getEvent().clone().event(EventType.UPDATE_CREDENTIAL).user(user)
                        .detail(Details.CREDENTIAL_TYPE, MpinCredentialModel.TYPE).success();
                this.otpSent = false;
                this.prefillUsername = user.getUsername();
                this.activeMethod = MultiAuthConstants.METHOD_MPIN;
                context.challenge(createLoginForm(context.form().setSuccess("multiAuthMpinReset")));
            }
            case INVALID -> {
                recordBruteForce(context, user);
                context.challenge(mpinResetForm(context, "multiAuthOtpInvalidLeft", null,
                        otp.remainingAttempts(authSession)));
            }
            case TOO_MANY_ATTEMPTS -> {
                recordBruteForce(context, user);
                this.otpSent = false;
                context.challenge(mpinResetForm(context, "multiAuthOtpTooMany", null));
            }
            default -> {
                this.otpSent = false;
                context.challenge(mpinResetForm(context, "multiAuthOtpExpired", null));
            }
        }
    }

    /** Stores (or replaces) the user's MPIN credential, PBKDF2-hashed. */
    private void setMpinCredential(AuthenticationFlowContext context, UserModel user, String mpin) {
        MpinCredentialProvider provider = (MpinCredentialProvider) context.getSession()
                .getProvider(CredentialProvider.class, MpinCredentialProviderFactory.PROVIDER_ID);
        provider.createCredential(context.getRealm(), user,
                MpinHash.encode(mpin, MpinHash.DEFAULT_ITERATIONS, mpin.length()));
    }

    private Response mpinChangeForm(AuthenticationFlowContext context, String errorKey, Object... params) {
        LoginFormsProvider form = context.form()
                .setAttribute("mpinLength", config.getMpinLength())
                .setAttribute("prefillUsername", prefillUsername == null ? "" : prefillUsername);
        if (errorKey != null) form.setError(errorKey, params);
        return form.createForm(MultiAuthConstants.MPIN_CHANGE_TEMPLATE);
    }

    private Response mpinResetForm(AuthenticationFlowContext context, String errorKey, String infoKey,
                                   Object... params) {
        LoginFormsProvider form = context.form()
                .setAttribute("mpinLength", config.getMpinLength())
                .setAttribute("otpLength", config.getOtpLength())
                .setAttribute("otpSent", otpSent)
                .setAttribute("otpMaxResend", config.getOtpMaxResend())
                .setAttribute("otpCooldownRemaining", otpCooldownRemaining)
                .setAttribute("prefillEmail", prefillEmail == null ? "" : prefillEmail);
        if (errorKey != null) form.setError(errorKey, withCooldown(errorKey, params));
        if (infoKey != null) form.setSuccess(infoKey);
        return form.createForm(MultiAuthConstants.MPIN_RESET_TEMPLATE);
    }

    // -----------------------------------------------------------------------
    // 3) Email + OTP
    // -----------------------------------------------------------------------

    private void handleEmailOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form) {
        if (!config.isEmailOtpEnabled()) {
            this.activeMethod = firstEnabledMethod();
            context.challenge(errorForm(context, "multiAuthMethodDisabled"));
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        EmailOtpService otp = new EmailOtpService(context.getSession(), config);
        String action = orDefault(form.getFirst(MultiAuthConstants.FIELD_ACTION), "send");

        switch (action) {
            case "verify" -> verifyEmailOtp(context, form, otp, authSession);
            case "send_verify" -> sendVerificationLink(context, form, authSession);
            default -> sendEmailOtp(context, form, otp, authSession);
        }
    }

    private void sendEmailOtp(AuthenticationFlowContext context, MultivaluedMap<String, String> form,
                              EmailOtpService otp, AuthenticationSessionModel authSession) {
        String email = trim(form.getFirst(MultiAuthConstants.FIELD_EMAIL));
        this.prefillEmail = email;

        if (isBlank(email)) {
            context.challenge(errorForm(context, "multiAuthMissingEmail"));
            return;
        }

        RealmModel realm = context.getRealm();
        UserModel user = context.getSession().users().getUserByEmail(realm, email);

        // Tell the user plainly why no code was sent.
        if (user == null) {
            log.debug("Email OTP: no account for the submitted email");
            context.getEvent().error(Errors.USER_NOT_FOUND);
            context.challenge(errorForm(context, "multiAuthOtpNoAccount"));
            return;
        }
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            context.challenge(errorForm(context, blocked));
            return;
        }
        if (config.isEmailVerifiedOnly() && !user.isEmailVerified()) {
            // Don't dead-end: the page offers to email a verification link.
            log.debugf("Email OTP: user '%s' email not verified", user.getUsername());
            this.emailNotVerified = true;
            this.verifyCooldownRemaining = verifyLinkCooldown(authSession);
            context.challenge(errorForm(context, "multiAuthOtpNotVerified"));
            return;
        }

        EmailOtpService.SendResult result = otp.sendOtp(authSession, user, Purpose.LOGIN);
        log.debugf("Email OTP send for user '%s' -> %s", user.getUsername(), result);
        this.otpCooldownRemaining = otp.remainingCooldown(authSession);
        switch (result) {
            case SENT -> {
                this.otpSent = true;
                context.challenge(createLoginForm(context.form().setSuccess("multiAuthOtpSent")));
            }
            case COOLDOWN -> {
                this.otpSent = hasPendingOtp(authSession);
                context.challenge(errorForm(context, "multiAuthOtpCooldown"));
            }
            case MAX_RESEND -> {
                this.otpSent = hasPendingOtp(authSession);
                context.challenge(errorForm(context, "multiAuthOtpMaxResend"));
            }
            default -> context.challenge(errorForm(context, "multiAuthOtpEmailFailed"));
        }
    }

    // --- Email not verified: send a verification link ------------------------

    /**
     * Emails a signed verification link (realm's standard verify-email template)
     * to the account's address. Opening it marks the email verified; the user then
     * signs in with Email OTP. Rate limited per login attempt (cooldown + max sends)
     * and per user across sessions.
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
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            context.challenge(errorForm(context, blocked));
            return;
        }
        if (user.isEmailVerified()) {
            context.challenge(createLoginForm(context.form().setSuccess("multiAuthEmailAlreadyVerified")));
            return;
        }

        this.emailNotVerified = true;

        int cooldown = verifyLinkCooldown(authSession);
        if (cooldown > 0) {
            this.verifyLinkSent = true;
            this.verifyCooldownRemaining = cooldown;
            context.challenge(errorForm(context, "multiAuthVerifyLinkCooldown", cooldown));
            return;
        }
        int sends = readIntNote(authSession, MultiAuthConstants.NOTE_VERIFY_SENDS);
        if (sends > config.getOtpMaxResend()) {
            this.verifyLinkSent = true;
            context.challenge(errorForm(context, "multiAuthVerifyLinkMax"));
            return;
        }
        if (!EmailOtpService.acquireUserCooldown(session, realm, user, "verify", config.getOtpResendCooldown())) {
            this.verifyLinkSent = sends > 0;
            this.verifyCooldownRemaining = config.getOtpResendCooldown();
            context.challenge(errorForm(context, "multiAuthVerifyLinkCooldown", config.getOtpResendCooldown()));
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

        // Record send attempt before SMTP delivery so failed sends stay rate-limited.
        authSession.setAuthNote(MultiAuthConstants.NOTE_VERIFY_LAST_SENT, String.valueOf(now));
        authSession.setAuthNote(MultiAuthConstants.NOTE_VERIFY_SENDS, String.valueOf(sends + 1));

        try {
            session.getProvider(EmailTemplateProvider.class)
                    .setRealm(realm)
                    .setUser(user)
                    .setAuthenticationSession(authSession)
                    .sendVerifyEmail(link, Math.max(1, TimeUnit.SECONDS.toMinutes(lifespan)));
        } catch (EmailException e) {
            log.warnf("Failed to send verification link to user '%s': %s", user.getUsername(), e.getMessage());
            context.getEvent().clone().event(EventType.SEND_VERIFY_EMAIL).user(user)
                    .detail(Details.EMAIL, user.getEmail()).error(Errors.EMAIL_SEND_FAILED);
            context.challenge(errorForm(context, "multiAuthOtpEmailFailed"));
            return;
        }

        context.getEvent().clone().event(EventType.SEND_VERIFY_EMAIL).user(user)
                .detail(Details.EMAIL, user.getEmail()).success();
        log.debugf("Verification link sent to user '%s'", user.getUsername());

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
        this.prefillEmail = user.getEmail();
        String blocked = blockedReason(context, user);
        if (blocked != null) {
            this.otpSent = false;
            otp.clear(authSession);
            context.challenge(errorForm(context, blocked));
            return;
        }
        if (isBlank(code)) {
            context.challenge(errorForm(context, "multiAuthMissingOtp"));
            return;
        }

        EmailOtpService.VerifyResult result = otp.verify(authSession, user, code, Purpose.LOGIN);
        log.debugf("Email OTP verify for user '%s' -> %s", user.getUsername(), result);
        switch (result) {
            case OK -> {
                // Re-check the policy at the moment of login (email may have changed).
                if (config.isEmailVerifiedOnly() && !user.isEmailVerified()) {
                    this.otpSent = false;
                    this.emailNotVerified = true;
                    context.challenge(errorForm(context, "multiAuthOtpNotVerified"));
                    return;
                }
                context.setUser(user);
                context.success();
            }
            case INVALID -> {
                // Every wrong code counts toward the realm's brute-force lockout.
                recordBruteForce(context, user);
                context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                        errorForm(context, "multiAuthOtpInvalidLeft", otp.remainingAttempts(authSession)));
            }
            case TOO_MANY_ATTEMPTS -> {
                this.otpSent = false;
                recordBruteForce(context, user);
                context.getEvent().user(user).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                        errorForm(context, "multiAuthOtpTooMany"));
            }
            default -> { // EXPIRED, NO_OTP, WRONG_USER
                this.otpSent = false;
                context.challenge(errorForm(context, "multiAuthOtpExpired"));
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

    private Response errorForm(AuthenticationFlowContext context, String messageKey, Object... params) {
        return createLoginForm(context.form().setError(messageKey, withCooldown(messageKey, params)));
    }

    /** Cooldown messages show the seconds left: fill {0} when the caller didn't. */
    private Object[] withCooldown(String messageKey, Object[] params) {
        if (params.length == 0 && "multiAuthOtpCooldown".equals(messageKey)) {
            // A cooldown set by another session isn't visible here: show the full wait.
            int seconds = otpCooldownRemaining > 0 ? otpCooldownRemaining : config.getOtpResendCooldown();
            return new Object[] { Math.max(1, seconds) };
        }
        return params;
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

    /**
     * Why this user may not use a secret right now, as a message key: account
     * disabled, or temporarily locked by brute-force detection. {@code null} = OK.
     */
    private String blockedReason(AuthenticationFlowContext context, UserModel user) {
        if (!user.isEnabled()) {
            context.getEvent().user(user).error(Errors.USER_DISABLED);
            return "multiAuthOtpDisabled";
        }
        RealmModel realm = context.getRealm();
        if (realm.isBruteForceProtected() && context.getSession().getProvider(BruteForceProtector.class)
                .isTemporarilyDisabled(context.getSession(), realm, user)) {
            context.getEvent().user(user).error(Errors.USER_TEMPORARILY_DISABLED);
            return "multiAuthTemporarilyLocked";
        }
        return null;
    }

    private void recordBruteForce(AuthenticationFlowContext context, UserModel user) {
        RealmModel realm = context.getRealm();
        if (realm.isBruteForceProtected()) {
            context.getSession().getProvider(BruteForceProtector.class)
                    // Keycloak 26.7+: last arg = auth categories; null always counts the failure.
                    .failedLogin(realm, user, context.getConnection(), context.getUriInfo(), null);
        }
    }

    private static boolean hasPendingOtp(AuthenticationSessionModel authSession) {
        return authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_HASH) != null;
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
