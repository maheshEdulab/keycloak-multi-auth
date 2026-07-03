<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true displayInfo=false; section>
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
                        <button class="ma-btn" type="submit"><span class="ma-btn-text">${msg("multiAuthSignIn")}</span></button>
                    </form>
                </#if>

                <#-- 2) Username + MPIN -->
                <#if enableMpin?? && enableMpin>
                    <form class="ma-form ma-panel <#if activeMethod == 'mpin'>ma-active</#if>"
                          data-method="mpin" action="${url.loginAction}" method="post" novalidate>
                        <input type="hidden" name="authMethod" value="mpin"/>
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
                    </form>
                </#if>

                <#-- 3) Email + OTP -->
                <#if enableEmailOtp?? && enableEmailOtp>
                    <form class="ma-form ma-panel <#if activeMethod == 'email_otp'>ma-active</#if>"
                          data-method="email_otp" action="${url.loginAction}" method="post" novalidate>
                        <input type="hidden" name="authMethod" value="email_otp"/>
                        <div class="ma-field">
                            <label for="ma-otp-email">${msg("multiAuthEmail")}</label>
                            <input id="ma-otp-email" class="ma-input" name="email" type="email"
                                   autocomplete="email" value="${(prefillEmail!'')}"/>
                        </div>

                        <#if otpSent?? && otpSent>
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
                otpCooldown: ${(otpCooldownRemaining!0)?c}
            };
        </script>
        <script src="${url.resourcesPath}/js/multi-auth.js"></script>

    </#if>
</@layout.registrationLayout>
