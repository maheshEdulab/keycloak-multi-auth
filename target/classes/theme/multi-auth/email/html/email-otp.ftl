<#ftl output_format="HTML">
<html>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9;padding:32px 0;">
    <tr>
      <td align="center">
        <table role="presentation" width="440" cellpadding="0" cellspacing="0"
               style="background:#ffffff;border-radius:14px;overflow:hidden;box-shadow:0 10px 30px rgba(15,23,42,.08);">
          <tr>
            <td style="padding:28px 32px 8px;color:#0f172a;font-size:18px;font-weight:700;">
              <#if senderName??>${senderName}<#else>Your one-time login code</#if>
            </td>
          </tr>
          <tr>
            <td style="padding:0 32px;color:#64748b;font-size:14px;">
              Hi <#if username??>${username}<#else>there</#if>, use the code below to sign in.
            </td>
          </tr>
          <tr>
            <td style="padding:20px 32px;">
              <div style="background:#eef2ff;border:1px solid #c7d2fe;border-radius:10px;text-align:center;
                          padding:18px;font-size:30px;letter-spacing:8px;font-weight:700;color:#3730a3;">
                ${otp}
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:0 32px 28px;color:#94a3b8;font-size:12px;">
              This code expires in ${ttlMinutes} minute(s). If you didn't request it, you can safely ignore this email.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
