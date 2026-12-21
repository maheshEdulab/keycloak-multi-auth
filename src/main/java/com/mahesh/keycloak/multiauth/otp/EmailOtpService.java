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
 * <p>Per-login state lives in the {@link AuthenticationSessionModel} notes: the
 * salted OTP hash, expiry, remaining attempts, send count, last-sent time, the
 * user it was issued to and its <i>purpose</i>. A code issued for one purpose
 * (e.g. MPIN reset) can never be used for another (e.g. login).
 *
 * <p>Rate limits:
 * <ul>
 *   <li>Cooldown between <i>every</i> send (first send included) and a cap on the
 *       total number of sends per login attempt.</li>
 *   <li>A per-user cooldown shared by all sessions and cluster nodes (Keycloak's
 *       single-use object store), so opening a new login tab does not reset it —
 *       this stops email flooding and OTP farming across sessions.</li>
 * </ul>
 */
public class EmailOtpService {

    private static final Logger log = Logger.getLogger(EmailOtpService.class);

    /** What an OTP may be used for. */
    public enum Purpose { LOGIN, MPIN_RESET }

    public enum SendResult { SENT, COOLDOWN, MAX_RESEND, EMAIL_FAILED }

    public enum VerifyResult { OK, EXPIRED, NO_OTP, TOO_MANY_ATTEMPTS, INVALID, WRONG_USER }

    private final KeycloakSession session;
    private final MultiAuthConfig config;

    public EmailOtpService(KeycloakSession session, MultiAuthConfig config) {
        this.session = session;
        this.config = config;
    }

    /**
     * Generate a fresh OTP for {@code purpose} and email it, subject to the
     * cooldown and send cap. Any previous code in this login attempt is replaced.
     */
    public SendResult sendOtp(AuthenticationSessionModel authSession, UserModel user, Purpose purpose) {
        int now = Time.currentTime();

        // Per-login-attempt limits (apply to the first send too).
        if (remainingCooldown(authSession) > 0) {
            return SendResult.COOLDOWN;
        }
        int sends = readInt(authSession, MultiAuthConstants.NOTE_OTP_RESENDS, 0);
        if (sends > config.getOtpMaxResend()) { // 1 initial send + N resends
            return SendResult.MAX_RESEND;
        }
        // Per-user limit across all sessions / nodes.
        if (!acquireUserCooldown(session, authSession.getRealm(), user, "otp", config.getOtpResendCooldown())) {
            return SendResult.COOLDOWN;
        }

        String otp = SecureOtp.generate(config.getOtpLength());
        byte[] salt = SecureOtp.newSalt();

        try {
            sendEmail(user, otp);
        } catch (EmailException e) {
            log.warnf("Failed to send email OTP to user %s: %s", user.getId(), e.getMessage());
            releaseUserCooldown(session, authSession.getRealm(), user, "otp");
            return SendResult.EMAIL_FAILED;
        }

        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_HASH, SecureOtp.hash(otp, salt));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_SALT, Base64.getEncoder().encodeToString(salt));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY, String.valueOf(now + config.getOtpTtl()));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_ATTEMPTS, String.valueOf(config.getOtpMaxAttempts()));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_LAST_SENT, String.valueOf(now));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_RESENDS, String.valueOf(sends + 1));
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_USER, user.getId());
        authSession.setAuthNote(MultiAuthConstants.NOTE_OTP_PURPOSE, purpose.name());
        return SendResult.SENT;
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

    /**
     * Verify a submitted OTP for the expected user and purpose; enforces expiry,
     * attempts and one-time use.
     */
    public VerifyResult verify(AuthenticationSessionModel authSession, UserModel user, String submitted,
                               Purpose purpose) {
        String hash = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_HASH);
        String salt = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_SALT);
        String expiry = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY);
        String otpUser = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_USER);
        String otpPurpose = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_PURPOSE);

        if (hash == null || salt == null || expiry == null) {
            return VerifyResult.NO_OTP;
        }
        if (!purpose.name().equals(otpPurpose)) {
            return VerifyResult.NO_OTP; // a code for another purpose doesn't count here
        }
        if (otpUser == null || !otpUser.equals(user.getId())) {
            return VerifyResult.WRONG_USER;
        }
        if (Time.currentTime() > parseOr(expiry, 0)) {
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

    /** Seconds until another code may be sent in this login attempt (0 = now). */
    public int remainingCooldown(AuthenticationSessionModel authSession) {
        String lastSent = authSession.getAuthNote(MultiAuthConstants.NOTE_OTP_LAST_SENT);
        if (lastSent == null) {
            return 0;
        }
        int elapsed = Time.currentTime() - parseOr(lastSent, 0);
        return Math.max(0, config.getOtpResendCooldown() - elapsed);
    }

    /** Remaining wrong entries allowed for the current code. */
    public int remainingAttempts(AuthenticationSessionModel authSession) {
        return readInt(authSession, MultiAuthConstants.NOTE_OTP_ATTEMPTS, 0);
    }

    /** Invalidate the current code (keeps the send counters / cooldown). */
    public void clear(AuthenticationSessionModel authSession) {
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_HASH);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_SALT);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_EXPIRY);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_ATTEMPTS);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_USER);
        authSession.removeAuthNote(MultiAuthConstants.NOTE_OTP_PURPOSE);
    }

    /**
     * Cluster-wide, per-user cooldown for outgoing emails of a given kind. Returns
     * {@code true} if an email may be sent now (and starts the cooldown).
     */
    public static boolean acquireUserCooldown(KeycloakSession session, RealmModel realm, UserModel user,
                                              String kind, int cooldownSeconds) {
        if (cooldownSeconds <= 0) {
            return true;
        }
        return session.singleUseObjects().putIfAbsent(cooldownKey(realm, user, kind), cooldownSeconds);
    }

    /** Release a previously acquired per-user cooldown (e.g., when SMTP delivery fails). */
    public static void releaseUserCooldown(KeycloakSession session, RealmModel realm, UserModel user, String kind) {
        session.singleUseObjects().remove(cooldownKey(realm, user, kind));
    }

    private static String cooldownKey(RealmModel realm, UserModel user, String kind) {
        return "multi-auth:" + kind + ":" + realm.getId() + ":" + user.getId();
    }

    private static int readInt(AuthenticationSessionModel authSession, String note, int fallback) {
        String value = authSession.getAuthNote(note);
        return value == null ? fallback : parseOr(value, fallback);
    }

    private static int parseOr(String value, int fallback) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
