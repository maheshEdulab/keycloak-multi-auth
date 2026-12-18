package com.mahesh.keycloak.multiauth.verifyemail;

import org.keycloak.authentication.actiontoken.DefaultActionToken;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Signed, time-limited action token behind the "verify your email" link sent
 * from the Email OTP tab when a user's email address is not verified yet.
 *
 * <p>It carries the user id, the email it was issued for (so the link stops
 * working if the address changes) and the login's authentication-session id, so
 * a click in the same browser can resume that sign-in on the Email OTP tab.
 */
public class MultiAuthVerifyEmailActionToken extends DefaultActionToken {

    public static final String TOKEN_TYPE = MultiAuthConstants.VERIFY_EMAIL_TOKEN_TYPE;

    public MultiAuthVerifyEmailActionToken(String userId, int absoluteExpirationInSecs,
                                           String compoundAuthenticationSessionId,
                                           String email, String clientId) {
        super(userId, TOKEN_TYPE, absoluteExpirationInSecs, null, compoundAuthenticationSessionId);
        setEmail(email);
        this.issuedFor = clientId;
    }

    /** For JSON deserialization. */
    private MultiAuthVerifyEmailActionToken() {
    }
}
