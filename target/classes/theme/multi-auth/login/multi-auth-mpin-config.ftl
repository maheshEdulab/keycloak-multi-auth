<#import "template.ftl" as layout>
<#import "multi-auth-common.ftl" as ma>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        <#if mpinMode == "reset">
            ${msg("multiAuthResetMpinTitle")}
        <#elseif mpinMode == "change">
            ${msg("multiAuthChangeMpinTitle")}
        <#else>
            ${msg("multiAuthSetMpinTitle")}
        </#if>
    <#elseif section = "form">

        <link rel="stylesheet" href="${url.resourcesPath}/css/multi-auth.css"/>
        <link rel="stylesheet" href="${url.resourcesPath}/css/branding.css"/>

        <div class="ma-wrap">
            <div class="ma-brand"></div>
            <form class="ma-form" action="${url.loginAction}" method="post" novalidate>
                <@ma.alert/>

                <#if requireCurrentMpin?? && requireCurrentMpin>
                    <div class="ma-field">
                        <label for="ma-current-mpin">${msg("multiAuthCurrentMpin")}</label>
                        <input id="ma-current-mpin" class="ma-input" name="currentMpin" type="password"
                               inputmode="numeric" pattern="[0-9]*" autocomplete="off" autofocus/>
                    </div>
                </#if>

                <#if requireCurrentPassword?? && requireCurrentPassword>
                    <div class="ma-field">
                        <label for="ma-current-password">${msg("multiAuthCurrentPassword")}</label>
                        <input id="ma-current-password" class="ma-input" name="currentPassword" type="password"
                               autocomplete="current-password" autofocus/>
                    </div>
                </#if>

                <div class="ma-field">
                    <label for="ma-new-mpin">${msg("multiAuthNewMpin")}</label>
                    <input id="ma-new-mpin" class="ma-input" name="mpin" type="password"
                           inputmode="numeric" pattern="[0-9]*" maxlength="8" autocomplete="off"/>
                </div>
                <div class="ma-field">
                    <label for="ma-confirm-mpin">${msg("multiAuthConfirmMpin")}</label>
                    <input id="ma-confirm-mpin" class="ma-input" name="mpinConfirm" type="password"
                           inputmode="numeric" pattern="[0-9]*" maxlength="8" autocomplete="off"/>
                </div>

                <button class="ma-btn" type="submit"><span class="ma-btn-text">${msg("multiAuthSaveMpin")}</span></button>
                <#if mpinExists?? && mpinExists>
                    <button class="ma-btn ma-btn-ghost" type="submit" name="cancel" value="1">${msg("multiAuthCancel")}</button>
                </#if>
            </form>
        </div>

        <script src="${url.resourcesPath}/js/multi-auth.js"></script>

    </#if>
</@layout.registrationLayout>
