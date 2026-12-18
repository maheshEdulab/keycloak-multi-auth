<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayMessage=false displayInfo=false; section>
    <#if section = "header">
        ${msg("multiAuthTitle")}
    <#elseif section = "form">

        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <#-- Build the list of enabled methods -->
        <#assign methods = []>
        <#if enablePassword?? && enablePassword>
            <#assign methods = methods + [{"id": "password", "label": msg("multiAuthTabPassword")}]>
        </#if>
        <#if enableMpin?? && enableMpin>
            <#assign methods = methods + [{"id": "mpin", "label": msg("multiAuthTabMpin")}]>
        </#if>
        <#if enableEmailOtp?? && enableEmailOtp>
            <#assign methods = methods + [{"id": "email_otp", "label": msg("multiAuthTabOtp")}]>
        </#if>

        <div class="ma-wrap">

            <div class="ma-brand"></div>

            <#if methods?size == 0>
                <div class="ma-note">${msg("multiAuthNoMethods")}</div>
            <#else>

                <#if methods?size gt 1>
                    <div class="ma-tabs" role="tablist" aria-label="${msg("multiAuthTitle")}">
                        <#list methods as m>
                            <button type="button" class="ma-tab" role="tab"
                                    data-method="${m.id}"
                                    aria-selected="${(activeMethod == m.id)?string('true','false')}">
                                ${m.label}
                            </button>
                        </#list>
                    </div>
                </#if>

                <#-- 1) Username + Password -->
                <#if enablePassword?? && enablePassword>
                    <form class="ma-form ma-panel <#if activeMethod == 'password'>ma-active</#if>"
                          data-method="password" action="${url.loginAction}" method="post" novalidate>
                        <input type="hidden" name="authMethod" value="password"/>
                        <#if activeMethod == 'password'><@ma.alert/></#if>
                        <div class="ma-field">
                            <label for="ma-pw-username">${msg("multiAuthUsername")}</label>
                            <input id="ma-pw-username" class="ma-input" name="username" type="text"
                                   autocomplete="username" value="${(prefillUsername!'')}" autofocus/>
                        </div>
                        <div class="ma-field">
                            <label for="ma-pw-password">${msg("multiAuthPassword")}</label>
                            <div class="ma-input-wrap">
                                <input id="ma-pw-password" class="ma-input" name="password" type="password"
                                       autocomplete="current-password"/>
                                <button type="button" class="ma-eye" data-target="ma-pw-password" aria-label="Show"></button>
                            </div>
                        </div>

                        <#-- Built-in Keycloak "Remember me" + "Forgot password", shown only
                             when the realm flags (Realm settings > Login) are enabled. -->
                        <#if (realm.rememberMe && !usernameHidden??) || realm.resetPasswordAllowed>
                            <div class="ma-inline">
                                <#if realm.rememberMe && !usernameHidden??>
                                    <label class="ma-remember">
                                        <input type="checkbox" name="rememberMe" <#if (login.rememberMe)!false>checked</#if>/>
                                        ${msg("rememberMe")}
                                    </label>
                                <#else>
                                    <span></span>
                                </#if>
                                <#if realm.resetPasswordAllowed>
                                    <a class="ma-link" href="${url.loginResetCredentialsUrl}">${msg("doForgotPassword")}</a>
                                </#if>
                            </div>
                        </#if>

                        <button class="ma-btn" type="submit"><span class="ma-btn-text">${msg("multiAuthSignIn")}</span></button>
                    </form>
                </#if>

                <#-- 2) Username + MPIN -->
                <#if enableMpin?? && enableMpin>
                    <form class="ma-form ma-panel <#if activeMethod == 'mpin'>ma-active</#if>"
                          data-method="mpin" action="${url.loginAction}" method="post" novalidate>
                        <input type="hidden" name="authMethod" value="mpin"/>
                        <#if activeMethod == 'mpin'><@ma.alert/></#if>
                        <#if mpinNotSet?? && mpinNotSet>
                            <div class="ma-note">${msg("multiAuthMpinNotSetHelp")}</div>
                        </#if>
                        <div class="ma-field">
                            <label for="ma-mpin-username">${msg("multiAuthUsername")}</label>
                            <input id="ma-mpin-username" class="ma-input" name="username" type="text"
                                   autocomplete="username" value="${(prefillUsername!'')}"/>
                        </div>
                        <div class="ma-field">
                            <label for="ma-mpin-pin">${msg("multiAuthMpin")}</label>
                            <div class="ma-input-wrap">
                                <input id="ma-mpin-pin" class="ma-input" name="mpin" type="password"
                                       inputmode="numeric" pattern="[0-9]*" maxlength="${mpinLength?c}"
                                       autocomplete="off" placeholder="${msg('multiAuthMpinPlaceholder')}"/>
                                <button type="button" class="ma-eye" data-target="ma-mpin-pin" aria-label="Show"></button>
                            </div>
                        </div>

                        <button class="ma-btn" type="submit"><span class="ma-btn-text">${msg("multiAuthSignIn")}</span></button>

                        <#-- Manage MPIN inline: Change (needs current MPIN) and Reset (email
                             OTP). Reset is gated by the same realm flag as forgot-password
                             (Realm settings > Login > Forgot password). -->
                        <div class="ma-inline">
                            <button class="ma-link" type="submit" name="authAction" value="change_show">${msg("multiAuthChangeMpin")}</button>
                            <#if realm.resetPasswordAllowed>
                                <button class="ma-link" type="submit" name="authAction" value="reset_show">${msg("multiAuthResetMpin")}</button>
                            <#else>
                                <span></span>
                            </#if>
                        </div>
                    </form>
                </#if>

                <#-- 3) Email + OTP -->
                <#if enableEmailOtp?? && enableEmailOtp>
                    <form class="ma-form ma-panel <#if activeMethod == 'email_otp'>ma-active</#if>"
                          data-method="email_otp" action="${url.loginAction}" method="post" novalidate>
                        <input type="hidden" name="authMethod" value="email_otp"/>
                        <#if activeMethod == 'email_otp'><@ma.alert/></#if>
                        <div class="ma-field">
                            <label for="ma-otp-email">${msg("multiAuthEmail")}</label>
                            <input id="ma-otp-email" class="ma-input" name="email" type="email"
                                   autocomplete="email" value="${(prefillEmail!'')}"/>
                        </div>

                        <#if emailNotVerified?? && emailNotVerified>
                            <#-- Email not verified: offer a verification link instead of a dead end. -->
                            <div class="ma-note ma-note-warn">
                                <#if verifyLinkSent?? && verifyLinkSent>
                                    ${msg("multiAuthVerifyLinkSentHelp")}
                                <#else>
                                    ${msg("multiAuthVerifyEmailHelp")}
                                </#if>
                            </div>
                            <button class="ma-btn" type="submit" name="authAction" value="send_verify"
                                    id="ma-verify-send"
                                    data-label="${msg(((verifyLinkSent!false))?then('multiAuthResendVerifyLink','multiAuthSendVerifyLink'))}">
                                <span class="ma-btn-text">${msg(((verifyLinkSent!false))?then('multiAuthResendVerifyLink','multiAuthSendVerifyLink'))}</span>
                            </button>
                            <button class="ma-btn ma-btn-ghost" type="submit" name="authAction" value="send">
                                <span class="ma-btn-text">${msg("multiAuthVerifiedSendCode")}</span>
                            </button>
                        <#elseif otpSent?? && otpSent>
                            <div class="ma-field">
                                <label for="ma-otp-code">${msg("multiAuthOtpCode")}</label>
                                <input id="ma-otp-code" class="ma-input" name="otp" type="text"
                                       inputmode="numeric" pattern="[0-9]*" maxlength="${otpLength?c}"
                                       autocomplete="one-time-code" autofocus/>
                            </div>
                            <div class="ma-row">
                                <button class="ma-btn" type="submit" name="authAction" value="verify">
                                    <span class="ma-btn-text">${msg("multiAuthVerify")}</span>
                                </button>
                                <button class="ma-btn ma-btn-ghost" type="submit" name="authAction" value="resend"
                                        id="ma-otp-resend" data-label="${msg('multiAuthResend')}">
                                    ${msg("multiAuthResend")}
                                </button>
                            </div>
                            <div class="ma-hint">${msg("multiAuthOtpMaxResendHint", otpMaxResend?c)}</div>
                        <#else>
                            <button class="ma-btn" type="submit" name="authAction" value="send">
                                <span class="ma-btn-text">${msg("multiAuthSendCode")}</span>
                            </button>
                        </#if>
                    </form>
                </#if>

            </#if>
        </div>

        <script>
            window.MA = {
                activeMethod: "${activeMethod}",
                otpSent: ${(otpSent?? && otpSent)?c},
                otpCooldown: ${(otpCooldownRemaining!0)?c},
                verifyCooldown: ${(verifyCooldownRemaining!0)?c}
            };
        </script>
        <script src="${url.resourcesPath}/js/multi-auth.js"></script>

    </#if>
</@layout.registrationLayout>
