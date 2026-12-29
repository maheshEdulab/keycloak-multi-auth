package com.mahesh.keycloak.multiauth.authenticator;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import com.mahesh.keycloak.multiauth.MultiAuthConstants;

/**
 * Registers the single-page multi-method authenticator and exposes every
 * behaviour as admin configuration (method toggles, MPIN length, OTP length /
 * TTL / attempts / cooldown / resend cap, verified-email-only, sender name).
 */
public class MultiAuthAuthenticatorFactory implements AuthenticatorFactory {

    private static final Requirement[] REQUIREMENT_CHOICES = {
            Requirement.REQUIRED,
            Requirement.ALTERNATIVE
    };

    @Override
    public String getId() {
        return MultiAuthConstants.AUTHENTICATOR_ID;
    }

    @Override
    public String getDisplayType() {
        return "Multi-Auth Login (Password / MPIN / Email OTP)";
    }

    @Override
    public String getHelpText() {
        return "Single-page login offering username+password, username+MPIN and email+OTP, "
                + "each independently toggleable.";
    }

    @Override
    public String getReferenceCategory() {
        return "multi-auth";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    // A new stateful instance per invocation (see the authenticator's per-request
    // fields). Keycloak calls create() for each execution round-trip.
    @Override
    public Authenticator create(KeycloakSession session) {
        return new MultiAuthAuthenticator();
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
                .property().name(MultiAuthConstants.CFG_ENABLE_PASSWORD)
                    .label("Enable Username + Password").type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true").helpText("Show and accept the password login method.").add()
                .property().name(MultiAuthConstants.CFG_ENABLE_MPIN)
                    .label("Enable Username + MPIN").type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true").helpText("Show and accept the MPIN login method.").add()
                .property().name(MultiAuthConstants.CFG_ENABLE_EMAIL_OTP)
                    .label("Enable Email + OTP").type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true").helpText("Show and accept the email OTP login method.").add()
                .property().name(MultiAuthConstants.CFG_MPIN_LENGTH)
                    .label("MPIN length (4-8, optional)").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue("")
                    .helpText("Optional exact MPIN digit length (4-8). Leave blank to allow any 4-8 digit MPIN.").add()
                .property().name(MultiAuthConstants.CFG_OTP_LENGTH)
                    .label("OTP length").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(String.valueOf(MultiAuthConstants.DEFAULT_OTP_LENGTH))
                    .helpText("Number of digits in the emailed OTP.").add()
                .property().name(MultiAuthConstants.CFG_OTP_TTL)
                    .label("OTP expiry (seconds)").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(String.valueOf(MultiAuthConstants.DEFAULT_OTP_TTL))
                    .helpText("How long an emailed OTP stays valid.").add()
                .property().name(MultiAuthConstants.CFG_OTP_MAX_ATTEMPTS)
                    .label("OTP max attempts").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(String.valueOf(MultiAuthConstants.DEFAULT_OTP_MAX_ATTEMPTS))
                    .helpText("Wrong OTP entries allowed before it is invalidated.").add()
                .property().name(MultiAuthConstants.CFG_OTP_RESEND_COOLDOWN)
                    .label("OTP resend cooldown (seconds)").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(String.valueOf(MultiAuthConstants.DEFAULT_OTP_RESEND_COOLDOWN))
                    .helpText("Minimum wait between OTP sends.").add()
                .property().name(MultiAuthConstants.CFG_OTP_MAX_RESEND)
                    .label("OTP max resends").type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(String.valueOf(MultiAuthConstants.DEFAULT_OTP_MAX_RESEND))
                    .helpText("How many times a code may be resent per login attempt.").add()
                .property().name(MultiAuthConstants.CFG_EMAIL_VERIFIED_ONLY)
                    .label("Email OTP only for verified emails").type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true").helpText("Require the user's email to be verified.").add()
                .property().name(MultiAuthConstants.CFG_SMTP_SENDER_NAME)
                    .label("SMTP sender name (optional)").type(ProviderConfigProperty.STRING_TYPE)
                    .helpText("Display name passed to the OTP email template.").add()
                .build();
    }

    @Override
    public void init(Config.Scope config) {
        // No global configuration.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-init work.
    }

    @Override
    public void close() {
        // Nothing to clean up.
    }
}
