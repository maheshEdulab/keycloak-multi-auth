package com.mahesh.keycloak.multiauth.credential;

/**
 * Rules every new MPIN must pass, wherever it is set (login page change/reset,
 * required actions). Returns a message key for the first rule broken, or
 * {@code null} when the MPIN is acceptable.
 */
public final class MpinPolicy {

    private static final String FORMAT = "\\d{4,8}";

    private MpinPolicy() {
    }

    public static String validate(String mpin, String confirm) {
        return validate(mpin, confirm, null);
    }

    /**
     * Validate an MPIN against format, weakness, and confirmation rules.
     * When {@code exactLength} is non-null (4-8), enforces that exact digit count
     * rather than allowing any 4-8 digit length.
     */
    public static String validate(String mpin, String confirm, Integer exactLength) {
        if (exactLength != null) {
            int len = Math.max(4, Math.min(8, exactLength));
            if (mpin == null || !mpin.matches("\\d{" + len + "}")) {
                return "multiAuthMpinInvalidExactLength";
            }
        } else if (mpin == null || !mpin.matches(FORMAT)) {
            return "multiAuthMpinInvalidFormat";
        }
        if (isWeak(mpin)) {
            return "multiAuthMpinTooWeak";
        }
        if (!mpin.equals(confirm)) {
            return "multiAuthMpinMismatch";
        }
        return null;
    }

    /** All digits the same (1111) or a straight run up or down (1234, 9876). */
    static boolean isWeak(String mpin) {
        boolean same = true;
        boolean ascending = true;
        boolean descending = true;
        for (int i = 1; i < mpin.length(); i++) {
            int prev = mpin.charAt(i - 1) - '0';
            int cur = mpin.charAt(i) - '0';
            same &= cur == prev;
            ascending &= cur == (prev + 1) % 10;
            descending &= cur == (prev + 9) % 10;
        }
        return same || ascending || descending;
    }
}
