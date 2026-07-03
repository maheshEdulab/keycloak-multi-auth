package com.mahesh.keycloak.multiauth.otp;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;
import com.mahesh.keycloak.multiauth.config.MultiAuthConfig;

/**
 * Email OTP lifecycle: generate, send via Keycloak's configured SMTP, and verify.
 *
 * <p>All state lives in the {@link AuthenticationSessionModel} notes (per login
 * attempt): the salted OTP hash, expiry, remaining attempts, resend count and
 * last-sent time. This gives one-time use, automatic expiry, replay protection,
 * rate limiting and resend cooldown without any persistent storage.
 */
public class EmailOtpService {

    private static final Logger log = Logger.getLogger(EmailOtpService.class);

    private final KeycloakSession session;
    private final MultiAuthConfig config;

    public EmailOtpService(KeycloakSession session, MultiAuthConfig config) {
        this.session = session;
        this.config = config;
    }

    public enum SendResult { SENT, COOLDOWN, MAX_RESEND, EMAIL_FAILED }

    public enum VerifyResult { OK, EXPIRED, NO_OTP, TOO_MANY_ATTEMPTS, INVALID, WRONG_USER }

    /**
     * Generate a fresh OTP and email it. Honours resend cooldown and the maximum
     * resend count when this is a resend rather than the first send.
     */
    public SendResult sendOtp(AuthenticationSessionModel authSession, UserModel user, boolean isResend) {
        int now = Time.currentTime();

        if (isResend) {
            String lastSent = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_LAST_SENT);
            if (lastSent != null && now - Integer.parseInt(lastSent) < config.getOtpResendCooldown()) {
                return SendResult.COOLDOWN;
            }
            int resends = readInt(authSession, MultiAuthConstants.NOTE_OTP_RESENDS, 0);
            if (resends >= config.getOtpMaxResend()) {
                return SendResult.MAX_RESEND;
            }
            authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_RESENDS, String.valueOf(resends + 1));
        } else {
            authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_RESENDS, "0");
        }

        String otp = SecureOtp.generate(config.getOtpLength());
        byte[] salt = SecureOtp.newSalt();

        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_HASH, SecureOtp.hash(otp, salt));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_SALT, Base64.getEncoder().encodeToString(salt));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY, String.valueOf(now + config.getOtpTtl()));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_ATTEMPTS, String.valueOf(config.getOtpMaxAttempts()));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_LAST_SENT, String.valueOf(now));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_USER, user.getId());

        try {
            sendEmail(user, otp);
            return SendResult.SENT;
        } catch (EmailException e) {
            log.warnf("Failed to send email OTP to user %s: %s", user.getId(), e.getMessage());
            return SendResult.EMAIL_FAILED;
        }
    }

    private void sendEmail(UserModel user, String otp) throws EmailException {
        RealmModel realm = session.getContext().getRealm();

        Map<String, Object> attributes = new HashMap<>();
        attributes.put("otp", otp);
        attributes.put("ttlMinutes", Math.max(1, config.getOtpTtl() / 60));
        attributes.put("username", user.getUsername());
        if (config.getSmtpSenderName() != null && !config.getSmtpSenderName().isBlank()) {
            attributes.put("senderName", config.getSmtpSenderName());
        }

        session.getProvider(EmailTemplateProvider.class)
                .setRealm(realm)
                .setUser(user)
                .send("emailOtpSubject", MultiAuthConstants.EMAIL_OTP_TEMPLATE, attributes);
    }

    /** Verify a submitted OTP for the expected user; enforces attempts + expiry. */
    public VerifyResult verify(AuthenticationSessionModel authSession, UserModel user, String submitted) {
        String hash = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_HASH);
        String salt = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_SALT);
        String expiry = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY);
        String otpUser = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_USER);

        if (hash == null || salt == null || expiry == null) {
            return VerifyResult.NO_OTP;
        }
        if (otpUser == null || !otpUser.equals(user.getId())) {
            return VerifyResult.WRONG_USER;
        }
        if (Time.currentTime() > Integer.parseInt(expiry)) {
            clear(authSession);
            return VerifyResult.EXPIRED;
        }

        int attempts = readInt(authSession, MultiAuthConstants.NOTE_OTP_ATTEMPTS, 0);
        if (attempts <= 0) {
            clear(authSession);
            return VerifyResult.TOO_MANY_ATTEMPTS;
        }

        if (SecureOtp.matches(submitted, salt, hash)) {
            clear(authSession); // one-time use: invalidate immediately
            return VerifyResult.OK;
        }

        attempts--;
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_ATTEMPTS, String.valueOf(attempts));
        if (attempts <= 0) {
            clear(authSession);
            return VerifyResult.TOO_MANY_ATTEMPTS;
        }
        return VerifyResult.INVALID;
    }

    public int remainingCooldown(AuthenticationSessionModel authSession) {
        String lastSent = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_LAST_SENT);
        if (lastSent == null) {
            return 0;
        }
        int elapsed = Time.currentTime() - Integer.parseInt(lastSent);
        return Math.max(0, config.getOtpResendCooldown() - elapsed);
    }

    public void clear(AuthenticationSessionModel authSession) {
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_HASH);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_SALT);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_ATTEMPTS);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_USER);
    }

    private static int readInt(AuthenticationSessionModel authSession, String note, int fallback) {
        String value = authSession.getAuthNote(note);
        if (value == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
