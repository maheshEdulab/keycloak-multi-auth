package com.mahesh.keycloak.multiauth.config;

import java.util.Map;

import org.keycloak.models.AuthenticatorConfigModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Type-safe view over the authenticator's admin configuration, with sensible
 * defaults so the provider works even before an admin sets anything. No values
 * are hardcoded at call sites — everything flows through here.
 */
public class MultiAuthConfig {

    private final Map<String, String> config;

    private MultiAuthConfig(Map<String, String> config) {
        this.config = config;
    }

    public static MultiAuthConfig from(AuthenticatorConfigModel model) {
        return new MultiAuthConfig(model == null ? Map.of() : model.getConfig());
    }

    // --- method toggles (enabled by default) -------------------------------
    public boolean isPasswordEnabled() {
        return getBool(MultiAuthConstants.CFG_ENABLE_PASSWORD, true);
    }

    public boolean isMpinEnabled() {
        return getBool(MultiAuthConstants.CFG_ENABLE_MPIN, true);
    }

    public boolean isEmailOtpEnabled() {
        return getBool(MultiAuthConstants.CFG_ENABLE_EMAIL_OTP, true);
    }

    // --- MPIN --------------------------------------------------------------
    /**
     * Exact MPIN length explicitly configured by the realm admin (clamped 4-8),
     * or {@code null} when unset (meaning any 4-8 digit MPIN is accepted).
     */
    public Integer getConfiguredMpinLength() {
        String value = config.get(MultiAuthConstants.CFG_MPIN_LENGTH);
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return clamp(Integer.parseInt(value.trim()),
                    MultiAuthConstants.MPIN_MIN_LENGTH, MultiAuthConstants.MPIN_MAX_LENGTH);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Max MPIN input length for UI forms (configured exact length, or 8 when unset). */
    public int getMpinLength() {
        Integer configured = getConfiguredMpinLength();
        return configured != null ? configured : MultiAuthConstants.MPIN_MAX_LENGTH;
    }

    // --- OTP ---------------------------------------------------------------
    public int getOtpLength() {
        return clamp(getInt(MultiAuthConstants.CFG_OTP_LENGTH, MultiAuthConstants.DEFAULT_OTP_LENGTH), 4, 10);
    }

    public int getOtpTtl() {
        return Math.max(30, getInt(MultiAuthConstants.CFG_OTP_TTL, MultiAuthConstants.DEFAULT_OTP_TTL));
    }

    public int getOtpMaxAttempts() {
        return Math.max(1, getInt(MultiAuthConstants.CFG_OTP_MAX_ATTEMPTS, MultiAuthConstants.DEFAULT_OTP_MAX_ATTEMPTS));
    }

    public int getOtpResendCooldown() {
        return Math.max(0, getInt(MultiAuthConstants.CFG_OTP_RESEND_COOLDOWN, MultiAuthConstants.DEFAULT_OTP_RESEND_COOLDOWN));
    }

    public int getOtpMaxResend() {
        return Math.max(0, getInt(MultiAuthConstants.CFG_OTP_MAX_RESEND, MultiAuthConstants.DEFAULT_OTP_MAX_RESEND));
    }

    public boolean isEmailVerifiedOnly() {
        return getBool(MultiAuthConstants.CFG_EMAIL_VERIFIED_ONLY, true);
    }

    public String getSmtpSenderName() {
        return config.get(MultiAuthConstants.CFG_SMTP_SENDER_NAME);
    }

    // --- helpers -----------------------------------------------------------
    private boolean getBool(String key, boolean fallback) {
        String value = config.get(key);
        return value == null || value.isBlank() ? fallback : Boolean.parseBoolean(value);
    }

    private int getInt(String key, int fallback) {
        String value = config.get(key);
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
