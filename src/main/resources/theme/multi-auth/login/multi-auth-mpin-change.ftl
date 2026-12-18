<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("multiAuthChangeMpinTitle")}
    <#elseif section = "form">
        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <div class="ma-wrap">
            <div class="ma-brand"></div>

            <form class="ma-form" action="${url.loginAction}" method="post" novalidate>
                <input type="hidden" name="authMethod" value="mpin"/>
                <@ma.alert/>

                <div class="ma-field">
                    <label for="ch-username">${msg("multiAuthUsername")}</label>
                    <input id="ch-username" class="ma-input" name="username" type="text"
                           autocomplete="username" value="${(prefillUsername!'')}" autofocus/>
                </div>

                <div class="ma-field">
                    <label for="ch-current">${msg("multiAuthCurrentMpin")}</label>
                    <div class="ma-input-wrap">
                        <input id="ch-current" class="ma-input" name="currentMpin" type="password"
                               inputmode="numeric" pattern="[0-9]*" autocomplete="off"/>
                        <button type="button" class="ma-eye" data-target="ch-current" aria-label="Show"></button>
                    </div>
                </div>

                <div class="ma-field">
                    <label for="ch-new">${msg("multiAuthNewMpin")}</label>
                    <div class="ma-input-wrap">
                        <input id="ch-new" class="ma-input" name="mpin" type="password"
                               inputmode="numeric" pattern="[0-9]*" maxlength="${mpinLength?c}" autocomplete="off"/>
                        <button type="button" class="ma-eye" data-target="ch-new" aria-label="Show"></button>
                    </div>
                </div>

                <div class="ma-field">
                    <label for="ch-confirm">${msg("multiAuthConfirmMpin")}</label>
                    <input id="ch-confirm" class="ma-input" name="mpinConfirm" type="password"
                           inputmode="numeric" pattern="[0-9]*" maxlength="${mpinLength?c}" autocomplete="off"/>
                </div>

                <button class="ma-btn" type="submit" name="authAction" value="change_submit">
                    <span class="ma-btn-text">${msg("multiAuthChangeMpin")}</span>
                </button>
                <div class="ma-inline">
                    <span></span>
                    <button class="ma-link" type="submit" name="authAction" value="back">${msg("multiAuthBackToSignIn")}</button>
                </div>
            </form>
        </div>

        <script src="${url.resourcesPath}/js/multi-auth.js"></script>
    </#if>
</@layout.registrationLayout>
