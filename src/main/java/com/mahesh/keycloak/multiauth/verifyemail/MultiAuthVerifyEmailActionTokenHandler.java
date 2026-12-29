package com.mahesh.keycloak.multiauth.verifyemail;

import java.net.URI;

import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.TokenVerifier.Predicate;
import org.keycloak.authentication.actiontoken.AbstractActionTokenHandler;
import org.keycloak.authentication.actiontoken.ActionTokenContext;
import org.keycloak.authentication.actiontoken.TokenUtils;

import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.util.AuthenticationFlowURLHelper;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Handles a click on the verification link sent from the Email OTP tab.
 *
 * <p>Keycloak has already checked the signature, expiry, user (exists, enabled)
 * and client before {@link #handleToken} runs, and {@link #getVerifiers} makes
 * sure the user's email still matches the one the link was sent to.
 *
 * <ul>
 *   <li><b>Same browser</b> (the login's authentication session is found): mark
 *       the email verified and send the user straight back to the login page,
 *       on the Email OTP tab with the address filled in, so they can request a
 *       code. The user is <i>not</i> signed in by the link itself.</li>
 *   <li><b>Another browser or device</b> (a fresh session was started): mark the
 *       email verified, drop the throwaway session and show a confirmation page;
 *       the user goes back to the original tab and signs in with Email OTP.</li>
 * </ul>
 */
public class MultiAuthVerifyEmailActionTokenHandler
        extends AbstractActionTokenHandler<MultiAuthVerifyEmailActionToken> {

    private static final Logger log = Logger.getLogger(MultiAuthVerifyEmailActionTokenHandler.class);

    public MultiAuthVerifyEmailActionTokenHandler() {
        super(MultiAuthVerifyEmailActionToken.TOKEN_TYPE,
                MultiAuthVerifyEmailActionToken.class,
                Messages.STALE_VERIFY_EMAIL_LINK,
                EventType.VERIFY_EMAIL,
                Errors.INVALID_TOKEN);
    }

    @Override
    public Predicate<? super MultiAuthVerifyEmailActionToken>[] getVerifiers(
            ActionTokenContext<MultiAuthVerifyEmailActionToken> tokenContext) {
        // The link is only valid for the address it was sent to.
        return TokenUtils.predicates(verifyEmail(tokenContext));
    }

    @Override
    public Response handleToken(MultiAuthVerifyEmailActionToken token,
                                ActionTokenContext<MultiAuthVerifyEmailActionToken> tokenContext) {
        KeycloakSession session = tokenContext.getSession();
        RealmModel realm = tokenContext.getRealm();
        AuthenticationSessionModel authSession = tokenContext.getAuthenticationSession();
        UserModel user = authSession.getAuthenticatedUser();

        EventBuilder event = tokenContext.getEvent()
                .event(EventType.VERIFY_EMAIL)
                .user(user)
                .detail(Details.EMAIL, user.getEmail());

        if (user.isEmailVerified()) {
            log.debugf("Verify-email link: '%s' was already verified", user.getUsername());
        } else {
            user.setEmailVerified(true);
            user.removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL);
            event.success();
            log.infof("Verify-email link: email verified for user '%s'", user.getUsername());
        }

        if (!tokenContext.isAuthenticationSessionFresh()) {
            // Same browser as the login: Keycloak set the token's user as the
            // session's authenticated user — undo that, the link is not a login.
            // Since 26.8.3 the user can't be changed or cleared with
            // setAuthenticatedUser(); resetAuthentication() is the supported way.
            // It also clears the auth notes, so the notice must be set after it.
            String verifiedEmail = user.getEmail();
            authSession.resetAuthentication();
            authSession.setAuthNote(MultiAuthConstants.NOTE_EMAIL_VERIFIED_NOTICE, verifiedEmail);

            // Back to the login page; MultiAuthAuthenticator#authenticate picks up
            // the note and opens the Email OTP tab.
            URI loginPage = new AuthenticationFlowURLHelper(session, realm, tokenContext.getUriInfo())
                    .getLastExecutionUrl(authSession);
            return Response.status(Response.Status.FOUND).location(loginPage).build();
        }

        // Another browser/device: there is no login to resume here.
        new AuthenticationSessionManager(session).removeAuthenticationSession(realm, authSession, true);

        LoginFormsProvider forms = session.getProvider(LoginFormsProvider.class)
                .setAuthenticationSession(authSession)
                .setUser(user);
        return forms
                .setAttribute("messageHeader", forms.getMessage(Messages.EMAIL_VERIFIED_HEADER, user.getEmail()))
                .setSuccess(Messages.EMAIL_VERIFIED)
                .createInfoPage();
    }
}
