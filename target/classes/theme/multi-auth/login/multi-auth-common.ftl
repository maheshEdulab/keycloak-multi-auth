<#-- Shared pieces for the multi-auth pages. -->

<#-- Inline alert for the current message (error / warning / success / info),
     shown inside the form it belongs to instead of Keycloak's top banner. -->
<#macro alert>
    <#if message?has_content && message.summary?has_content>
        <#assign maType = (message.type)!'info'>
        <div class="ma-alert ma-alert-${maType}" role="${(maType == 'error' || maType == 'warning')?then('alert','status')}" aria-live="polite">
            <span class="ma-alert-icon" aria-hidden="true">
                <#if maType == 'success'>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                <#elseif maType == 'info'>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                <#else>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                </#if>
            </span>
            <span class="ma-alert-text">${kcSanitize(message.summary)?no_esc}</span>
        </div>
    </#if>
</#macro>
