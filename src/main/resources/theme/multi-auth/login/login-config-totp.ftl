<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayRequiredFields=false displayMessage=false; section>
    <#if section = "header">
        ${msg("multiAuthTotpSetupTitle")}
    <#elseif section = "form">
        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <div class="ma-wrap">
            <div class="ma-brand"></div>
            <@ma.alert/>

            <p class="ma-totp-lead">${msg("multiAuthTotpSetupIntro")}</p>

            <#if mode?? && mode == "manual">
                <div class="ma-note">
                    <div class="ma-totp-step">${msg("multiAuthTotpManualStep")}</div>
                    <div class="ma-totp-secret" id="kc-totp-secret-key">${totp.totpSecretEncoded}</div>
                    <div class="ma-totp-meta">
                        <span>${msg("loginTotpType")}: ${msg("loginTotp." + totp.policy.type)}</span>
                        <span>${msg("loginTotpAlgorithm")}: ${totp.policy.getAlgorithmKey()}</span>
                        <span>${msg("loginTotpDigits")}: ${totp.policy.digits}</span>
                        <#if totp.policy.type == "totp">
                            <span>${msg("loginTotpInterval")}: ${totp.policy.period}s</span>
                        <#elseif totp.policy.type == "hotp">
                            <span>${msg("loginTotpCounter")}: ${totp.policy.initialCounter}</span>
                        </#if>
                    </div>
                </div>
                <div class="ma-totp-switch">
                    <a class="ma-link" id="mode-barcode" href="${totp.qrUrl}">${msg("loginTotpScanBarcode")}</a>
                </div>
            <#else>
                <div class="ma-totp-qr-wrap">
                    <img id="kc-totp-secret-qr-code"
                         class="ma-totp-qr"
                         src="data:image/png;base64, ${totp.totpSecretQrCode}"
                         alt="${msg('multiAuthTotpQrAlt')}"/>
                </div>
                <div class="ma-totp-switch">
                    <a class="ma-link" id="mode-manual" href="${totp.manualUrl}">${msg("loginTotpUnableToScan")}</a>
                </div>
            </#if>

            <form action="${url.loginAction}" id="kc-totp-settings-form" method="post" class="ma-form">
                <input type="hidden" id="totpSecret" name="totpSecret" value="${totp.totpSecret}"/>
                <#if mode??><input type="hidden" id="mode" name="mode" value="${mode}"/></#if>

                <div class="ma-field">
                    <label for="totp">${msg("authenticatorCode")}</label>
                    <input type="text" id="totp" name="totp" class="ma-input"
                           inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" autofocus/>
                </div>

                <div class="ma-field">
                    <label for="userLabel">${msg("loginTotpDeviceName")}</label>
                    <input type="text" id="userLabel" name="userLabel" class="ma-input"
                           autocomplete="off" placeholder="${msg('multiAuthTotpDevicePlaceholder')}"/>
                </div>

                <label class="ma-remember ma-totp-logout">
                    <input type="checkbox" id="logout-sessions" name="logout-sessions" value="on" checked/>
                    ${msg("logoutOtherSessions")}
                </label>

                <#if isAppInitiatedAction??>
                    <div class="ma-row">
                        <button type="submit" class="ma-btn" id="saveTOTPBtn">
                            <span class="ma-btn-text">${msg("doSubmit")}</span>
                        </button>
                        <button type="submit" class="ma-btn ma-btn-ghost" id="cancelTOTPBtn"
                                name="cancel-aia" value="true">
                            ${msg("doCancel")}
                        </button>
                    </div>
                <#else>
                    <button type="submit" class="ma-btn" id="saveTOTPBtn">
                        <span class="ma-btn-text">${msg("doSubmit")}</span>
                    </button>
                </#if>
            </form>
        </div>
    </#if>
</@layout.registrationLayout>
