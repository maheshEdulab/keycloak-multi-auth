package com.mahesh.keycloak.multiauth;

/**
 * Shared identifiers and configuration keys for the multi-auth provider.
 * Centralised so IDs never drift between the authenticator, required actions,
 * credential provider and templates.
 */
public final class MultiAuthConstants {

    private MultiAuthConstants() {
    }

    // --- provider ids ------------------------------------------------------
    public static final String AUTHENTICATOR_ID = "multi-auth-authenticator";
    /** Post-login step: queues "Set MPIN" for users who have none. */
    public static final String REQUIRE_MPIN_SETUP_ID = "multi-auth-require-mpin-setup";
    /** Reset-credentials step: queues "Set MPIN" so a forgotten MPIN is replaced. */
    public static final String RESET_MPIN_ACTION_ID = "multi-auth-reset-mpin-action";
    public static final String MPIN_CREDENTIAL_TYPE = "mpin";

    public static final String RA_SET_MPIN = "multi-auth-set-mpin";
    public static final String RA_RESET_MPIN = "multi-auth-reset-mpin";
    public static final String RA_CHANGE_MPIN = "multi-auth-change-mpin";

    // --- login form fields -------------------------------------------------
    public static final String FIELD_METHOD = "authMethod";       // password | mpin | email_otp
    public static final String FIELD_ACTION = "authAction";       // send | resend | verify | login
    public static final String FIELD_USERNAME = "username";
    public static final String FIELD_PASSWORD = "password";
    public static final String FIELD_MPIN = "mpin";
    public static final String FIELD_CURRENT_MPIN = "currentMpin";   // change MPIN
    public static final String FIELD_MPIN_CONFIRM = "mpinConfirm";   // change / reset MPIN
    public static final String FIELD_EMAIL = "email";
    public static final String FIELD_OTP = "otp";

    public static final String METHOD_PASSWORD = "password";
    public static final String METHOD_MPIN = "mpin";
    public static final String METHOD_EMAIL_OTP = "email_otp";

    // --- authentication-session notes (email OTP state) --------------------
    public static final String NOTE_OTP_HASH = "maOtpHash";
    public static final String NOTE_OTP_SALT = "maOtpSalt";
    public static final String NOTE_OTP_EXPIRY = "maOtpExpiry";       // epoch seconds
    public static final String NOTE_OTP_ATTEMPTS = "maOtpAttempts";   // remaining
    public static final String NOTE_OTP_LAST_SENT = "maOtpLastSent";  // epoch seconds
    public static final String NOTE_OTP_RESENDS = "maOtpResends";     // codes sent so far
    public static final String NOTE_OTP_PURPOSE = "maOtpPurpose";     // LOGIN | MPIN_RESET
    /** Wrong current-MPIN / password entries in the MPIN required action. */
    public static final String NOTE_RA_FAILURES = "maRaFailures";
    public static final String NOTE_OTP_USER = "maOtpUserId";

    // --- email verification link (sent from the Email OTP tab) -------------
    /** Action-token type of the "verify your email" link. */
    public static final String VERIFY_EMAIL_TOKEN_TYPE = "multi-auth-verify-email";
    public static final String NOTE_VERIFY_LAST_SENT = "maVerifyLastSent";    // epoch seconds
    public static final String NOTE_VERIFY_SENDS = "maVerifySends";           // links sent
    /** Set by the link handler (same browser): the email that was just verified. */
    public static final String NOTE_EMAIL_VERIFIED_NOTICE = "maEmailVerifiedNotice";

    // --- authenticator config keys -----------------------------------------
    public static final String CFG_ENABLE_PASSWORD = "enablePassword";
    public static final String CFG_ENABLE_MPIN = "enableMpin";
    public static final String CFG_ENABLE_EMAIL_OTP = "enableEmailOtp";
    public static final String CFG_MPIN_LENGTH = "mpinLength";
    public static final String CFG_OTP_LENGTH = "otpLength";
    public static final String CFG_OTP_TTL = "otpTtlSeconds";
    public static final String CFG_OTP_MAX_ATTEMPTS = "otpMaxAttempts";
    public static final String CFG_OTP_RESEND_COOLDOWN = "otpResendCooldown";
    public static final String CFG_OTP_MAX_RESEND = "otpMaxResend";
    public static final String CFG_EMAIL_VERIFIED_ONLY = "emailVerifiedOnly";
    public static final String CFG_SMTP_SENDER_NAME = "smtpSenderName";

    // --- defaults ----------------------------------------------------------
    public static final int MPIN_MIN_LENGTH = 4;
    public static final int MPIN_MAX_LENGTH = 8;
    public static final int DEFAULT_MPIN_LENGTH = MPIN_MIN_LENGTH;
    public static final int DEFAULT_OTP_LENGTH = 6;
    public static final int DEFAULT_OTP_TTL = 300;              // 5 minutes
    public static final int DEFAULT_OTP_MAX_ATTEMPTS = 3;
    public static final int DEFAULT_OTP_RESEND_COOLDOWN = 30;   // seconds
    public static final int DEFAULT_OTP_MAX_RESEND = 3;

    // --- templates ---------------------------------------------------------
    public static final String LOGIN_TEMPLATE = "multi-auth-login.ftl";
    public static final String MPIN_CONFIG_TEMPLATE = "multi-auth-mpin-config.ftl";
    public static final String MPIN_CHANGE_TEMPLATE = "multi-auth-mpin-change.ftl";
    public static final String MPIN_RESET_TEMPLATE = "multi-auth-mpin-reset.ftl";
    public static final String EMAIL_OTP_TEMPLATE = "email-otp.ftl";
}
