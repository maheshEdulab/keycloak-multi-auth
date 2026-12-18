<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("multiAuthResetMpinTitle")}
    <#elseif section = "form">
        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <div class="ma-wrap">
            <div class="ma-brand"></div>

            <form class="ma-form" action="${url.loginAction}" method="post" novalidate>
                <input type="hidden" name="authMethod" value="mpin"/>
                <@ma.alert/>

                <div class="ma-field">
                    <label for="rs-email">${msg("multiAuthEmail")}</label>
                    <input id="rs-email" class="ma-input" name="email" type="email"
                           autocomplete="email" value="${(prefillEmail!'')}" <#if !(otpSent?? && otpSent)>autofocus</#if>/>
                </div>

                <#if otpSent?? && otpSent>
                    <div class="ma-field">
                        <label for="rs-otp">${msg("multiAuthOtpCode")}</label>
                        <input id="rs-otp" class="ma-input" name="otp" type="text"
                               inputmode="numeric" pattern="[0-9]*" maxlength="${otpLength?c}"
                               autocomplete="one-time-code" autofocus/>
                    </div>
                    <div class="ma-field">
                        <label for="rs-new">${msg("multiAuthNewMpin")}</label>
                        <div class="ma-input-wrap">
                            <input id="rs-new" class="ma-input" name="mpin" type="password"
                                   inputmode="numeric" pattern="[0-9]*" maxlength="${mpinLength?c}" autocomplete="off"/>
                            <button type="button" class="ma-eye" data-target="rs-new" aria-label="Show"></button>
                        </div>
                    </div>
                    <div class="ma-field">
                        <label for="rs-confirm">${msg("multiAuthConfirmMpin")}</label>
                        <input id="rs-confirm" class="ma-input" name="mpinConfirm" type="password"
                               inputmode="numeric" pattern="[0-9]*" maxlength="${mpinLength?c}" autocomplete="off"/>
                    </div>
                    <div class="ma-row">
                        <button class="ma-btn" type="submit" name="authAction" value="reset_verify">
                            <span class="ma-btn-text">${msg("multiAuthResetMpin")}</span>
                        </button>
                        <button class="ma-btn ma-btn-ghost" type="submit" name="authAction" value="reset_send"
                                id="ma-otp-resend" data-label="${msg('multiAuthResend')}">
                            ${msg("multiAuthResend")}
                        </button>
                    </div>
                <#else>
                    <button class="ma-btn" type="submit" name="authAction" value="reset_send">
                        <span class="ma-btn-text">${msg("multiAuthSendCode")}</span>
                    </button>
                </#if>

                <div class="ma-inline">
                    <span></span>
                    <button class="ma-link" type="submit" name="authAction" value="back">${msg("multiAuthBackToSignIn")}</button>
                </div>
            </form>
        </div>

        <script>
            window.MA = { activeMethod: "mpin", otpSent: ${(otpSent?? && otpSent)?c}, otpCooldown: ${(otpCooldownRemaining!0)?c} };
        </script>
        <script src="${url.resourcesPath}/js/multi-auth.js"></script>
    </#if>
</@layout.registrationLayout>
