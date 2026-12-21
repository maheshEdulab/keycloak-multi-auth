<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("multiAuthTotpLoginTitle")}
    <#elseif section = "form">
        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <div class="ma-wrap">
            <div class="ma-brand"></div>
            <@ma.alert/>

            <p class="ma-totp-lead">${msg("multiAuthTotpLoginIntro")}</p>

            <form id="kc-otp-login-form" class="ma-form" action="${url.loginAction}" method="post">
                <#if otpLogin.userOtpCredentials?size gt 1>
                    <div class="ma-field">
                        <label>${msg("multiAuthTotpChooseDevice")}</label>
                        <div class="ma-totp-devices">
                            <#list otpLogin.userOtpCredentials as otpCredential>
                                <label class="ma-totp-device">
                                    <input id="kc-otp-credential-${otpCredential?index}"
                                           type="radio"
                                           name="selectedCredentialId"
                                           value="${otpCredential.id}"
                                           <#if otpCredential.id == otpLogin.selectedCredentialId>checked="checked"</#if>/>
                                    <span>${otpCredential.userLabel}</span>
                                </label>
                            </#list>
                        </div>
                    </div>
                </#if>

                <div class="ma-field">
                    <label for="otp">${msg("loginOtpOneTime")}</label>
                    <input id="otp" name="otp" type="text" class="ma-input"
                           inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" autofocus/>
                </div>

                <button class="ma-btn" name="login" id="kc-login" type="submit">
                    <span class="ma-btn-text">${msg("doLogIn")}</span>
                </button>
            </form>
        </div>
    </#if>
</@layout.registrationLayout>
