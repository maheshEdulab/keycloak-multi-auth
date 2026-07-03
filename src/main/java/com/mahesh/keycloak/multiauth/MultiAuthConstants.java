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
    public static final String NOTE_OTP_RESENDS = "maOtpResends";     // used
    public static final String NOTE_OTP_USER = "maOtpUserId";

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
    public static final int DEFAULT_MPIN_LENGTH = 6;
    public static final int DEFAULT_OTP_LENGTH = 6;
    public static final int DEFAULT_OTP_TTL = 300;              // 5 minutes
    public static final int DEFAULT_OTP_MAX_ATTEMPTS = 3;
    public static final int DEFAULT_OTP_RESEND_COOLDOWN = 30;   // seconds
    public static final int DEFAULT_OTP_MAX_RESEND = 3;

    // --- templates ---------------------------------------------------------
    public static final String LOGIN_TEMPLATE = "multi-auth-login.ftl";
    public static final String MPIN_CONFIG_TEMPLATE = "multi-auth-mpin-config.ftl";
    public static final String EMAIL_OTP_TEMPLATE = "email-otp.ftl";
}
