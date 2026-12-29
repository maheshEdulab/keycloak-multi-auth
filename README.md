# Keycloak Multi-Auth (Password / MPIN / Email OTP)

A production-ready Keycloak **authentication provider** that offers three login
methods on a **single, SPA-like page** — switch tabs with no page reload:

1. **Username + Password** — delegates to Keycloak's own validation, so
   brute-force detection, account lockout, password policies and required
   actions are all preserved.
2. **Username + MPIN** — a 4–8 digit PIN stored as a first-class Keycloak
   **credential** (PBKDF2-hashed, never plaintext, constant-time verify). If no
   MPIN is set, the user is guided to create one instead of just failing.
3. **Email + OTP** — a cryptographically secure one-time code emailed through
   Keycloak's **configured SMTP** (no external email provider). Configurable
   length, expiry, attempts, resend cooldown and resend cap; one-time use;
   replay-protected.

Each method can be enabled/disabled by the admin, MPIN can be set/changed/reset
via **Required Actions**, and the whole thing ships with a modern, responsive,
dark-mode login theme.

- **Keycloak:** 26+ (Quarkus). **Java:** builds to 17 bytecode (runs on KC's
  Java 21); bump `<maven.compiler.release>` to 21 to target 21 directly.

---

## Project layout

```
keycloak-multi-auth/
├── pom.xml
├── docker-compose.yml
├── src/main/java/com/mahesh/keycloak/multiauth/
│   ├── MultiAuthConstants.java
│   ├── authenticator/         MultiAuthAuthenticator (+Factory)      — the SPA login
│   │                          RequireMpinSetupAuthenticator (+Factory) — force MPIN creation after login
│   │                          ResetMpinActionAuthenticator (+Factory)  — new MPIN in the "forgot" flow
│   ├── credential/            MpinCredential{Model,Data,SecretData,Provider,Factory}, MpinHash
│   ├── otp/                   SecureOtp, EmailOtpService              — email OTP lifecycle
│   ├── config/                MultiAuthConfig                        — typed admin config
│   ├── verifyemail/           MultiAuthVerifyEmailActionToken (+Handler) — "verify your email" link
│   └── requiredaction/        Set/Change/Reset MPIN required actions
└── src/main/resources/
    ├── META-INF/services/…    SPI registrations (authenticator, required actions, credential,
    │                          action-token handler)
    ├── META-INF/keycloak-themes.json
    └── theme/multi-auth/
        ├── login/  theme.properties, multi-auth-login.ftl, multi-auth-mpin-config.ftl,
        │           multi-auth-mpin-change.ftl, multi-auth-mpin-reset.ftl,
        │           messages/, resources/css/multi-auth.css, resources/js/multi-auth.js
        └── email/  html/ + text/ email-otp.ftl, messages/
```

---

## 1. Build

```bash
mvn clean package
# -> target/keycloak-multi-auth.jar
```

## 2. Deploy

### Docker (one command)
```bash
docker compose up
# Keycloak: http://localhost:8080   (admin/admin)
# MailHog (OTP inbox): http://localhost:8025
```
`docker-compose.yml` mounts the jar into `/opt/keycloak/providers/`. On start,
`start-dev` re-runs the provider build automatically.

### Existing container
```bash
docker cp target/keycloak-multi-auth.jar <container>:/opt/keycloak/providers/
docker restart <container>
```

### Bare metal
```bash
cp target/keycloak-multi-auth.jar $KEYCLOAK_HOME/providers/
$KEYCLOAK_HOME/bin/kc.sh build && $KEYCLOAK_HOME/bin/kc.sh start-dev
```

## 3. Configure the realm (once)

Assuming a realm `myrealm`.

### 3.1 Themes
Realm settings → **Themes**:
- **Login theme:** `multi-auth`  *(required — renders the SPA login page)*
- **Email theme:** `multi-auth`  *(required for the OTP email template)*

### 3.2 SMTP (for Email OTP)
Realm settings → **Email**: set Host/Port/From (and auth if needed). With the
Docker compose above use Host `mailhog`, Port `1025`, From `no-reply@example.com`.

### 3.3 User Profile (Keycloak 26)
No custom user attributes are used (MPIN is a credential), so nothing needed here.

### 3.4 Enable the Required Actions
Authentication → **Required actions** → enable **Set MPIN**, **Change MPIN**,
**Reset MPIN**. Optionally toggle **Set MPIN → Default action** so new users are
prompted to create an MPIN after their first login.

### 3.5 Authentication flow
Authentication → **Flows** → **Create flow** `multi-auth-browser` (Basic flow):
```
multi-auth-browser
├─ Cookie ................................................ Alternative
└─ Multi-Auth Login (Password / MPIN / Email OTP) ....... Required
```
- Add **Cookie** (Alternative) for SSO, then **Add execution → "Multi-Auth Login
  (Password / MPIN / Email OTP)"** and set it **Required**.
- Click the ⚙ (gear) on that execution to open its **config** and set the
  toggles / limits (see §4). Save.
- **Action → Bind flow → Browser flow**.

That single execution renders all three tabs and handles every method.

**Optional — force every user to create an MPIN.** Put the login step in a
sub-flow and add **"Require MPIN Setup"** (Required) *after* it:
```
multi-auth-browser
├─ Cookie ................................................ Alternative
└─ login (sub-flow) ...................................... Alternative
   ├─ Multi-Auth Login (Password / MPIN / Email OTP) .... Required
   └─ Require MPIN Setup ................................. Required
```
A user without an MPIN gets the **Set MPIN** page right after signing in.

**Optional — add TOTP 2FA (custom Authenticator app).** Place Keycloak's built-in
**OTP Form** (or **Conditional OTP**) right after `Multi-Auth Login` inside the sub-flow:
```
multi-auth-browser
├─ Cookie ................................................ Alternative
└─ login (sub-flow) ...................................... Alternative
   ├─ Multi-Auth Login (Password / MPIN / Email OTP) .... Required
   └─ OTP Form ........................................... Required
```
The `multi-auth` theme ships themed `login-config-totp.ftl` and `login-otp.ftl`
templates tailored for a custom RFC 6238 TOTP authenticator app (customize copy
in `messages_en.properties`).

**Optional — reset MPIN from "Forgot password?".** In a copy of the
**reset credentials** flow, add **"Reset MPIN Action"** (Required) after the
identity-check steps. The user is then asked to choose a new MPIN.

## 4. Admin configuration (per execution)

Gear icon on the *Multi-Auth Login* execution:

| Setting | Default | Meaning |
|---|---|---|
| Enable Username + Password | on | show/accept password login |
| Enable Username + MPIN | on | show/accept MPIN login |
| Enable Email + OTP | on | show/accept email OTP login |
| MPIN length (4–8, optional) | *(blank: 4–8)* | optional exact digit count; leave blank to allow any 4–8 digit MPIN |
| OTP length | 6 | digits in the emailed code |
| OTP expiry (seconds) | 300 | code validity |
| OTP max attempts | 3 | wrong entries before invalidation |
| OTP resend cooldown (seconds) | 30 | wait between sends |
| OTP max resends | 3 | resends per login attempt |
| Email OTP only for verified emails | on | require verified email (unverified users are offered a verification link) |
| SMTP sender name | — | passed to the email template |

A disabled method's tab is hidden **and** the authenticator rejects that method
server-side.

## 5. MPIN lifecycle

- **Create:** first login via password/OTP, then the **Set MPIN** required action
  (auto-prompted if set as a default action), or from the Account Console.
- **Change:** **Change MPIN** required action — asks for the **current MPIN**.
- **Reset (forgot):** **Reset MPIN** required action — asks for the **current
  password**. (Assign it to a user in Users → Required actions.)
- On the login page, if a user tries MPIN before setting one, they're shown a
  hint to sign in another way and create it — login isn't hard-failed.
- **On the login page itself (MPIN tab), no login needed first:**
  - **Change MPIN** — username + current MPIN + new MPIN (twice).
  - **Forgot MPIN** — enter email → receive an OTP → enter OTP + new MPIN (twice).
  After either, the user returns to the MPIN tab with a success message.

## 5a. Email OTP with an unverified email

When *Email OTP only for verified emails* is on and the address isn't verified,
the Email OTP tab no longer dead-ends. It shows **Send verification link**:

1. The user clicks it; a signed, time-limited link is emailed with the realm's
   standard *verify email* template (lifespan: Realm settings → Tokens → *User-
   initiated action lifespan*, or its *Verify email* override). Resends follow
   the OTP resend cooldown / max-resend settings.
2. Opening the link marks the email **verified** (event `VERIFY_EMAIL`). It never
   signs the user in.
   - **Same browser:** the user lands back on the login page, Email OTP tab, with
     the address filled in and a "verified" message — they tap **Send code**.
   - **Other device:** a "Your email address has been verified" page; the user
     returns to the original tab and taps **I've verified my email - Send code**.
3. The link only works for the address it was sent to (changing the email
   invalidates it). Requires SMTP on the realm (section 3.2).

## 6. Try it

1. Login theme + email + SMTP configured, flow bound (above).
2. Open your app / `.../realms/myrealm/account` → the multi-auth page appears.
3. **Password** tab → sign in normally.
4. Get prompted (or use Account Console) to **Set MPIN** → choose a PIN.
5. Log out → **MPIN** tab → username + PIN → in.
6. **Email OTP** tab → enter email → **Send code** → grab it from MailHog
   (http://localhost:8025) → **Verify**.

---

## Security notes (OWASP-aligned)

> **Turn on brute-force detection** (Realm settings -> Security defenses ->
> Brute force detection). MPIN and OTP lockout across sessions is enforced by it;
> with it off, MPIN guesses are limited only per login attempt, the same as passwords.

- **No plaintext secrets:** MPIN is PBKDF2-SHA512 (210k iters, per-user salt);
  OTP is salted-SHA-256 in the auth session only. Both compared constant-time.
- **Brute force:** every secret check (password, MPIN, *current* MPIN on Change
  MPIN, OTP for login and for Forgot MPIN, current MPIN/password in the MPIN
  required actions) refuses a locked account and records each wrong entry with
  Keycloak's `BruteForceProtector` + an `*_ERROR` event. The required actions also
  end the login after 5 wrong entries.
- **OTP hardening:** cryptographic RNG, one-time use, expiry, capped attempts
  (remaining count shown), cooldown on *every* send and a cap on total sends per
  login attempt, plus a per-user cooldown shared by all sessions/cluster nodes
  (Keycloak single-use store), so new tabs can't be used to flood an inbox.
  Codes are bound to a user **and a purpose**: a Forgot-MPIN code can't sign in.
- **Verified email:** with *Email OTP only for verified emails* on, no OTP (login
  or Forgot MPIN) is ever sent to an unverified address; users get a signed
  verification link instead (section 5a).
- **Forgot MPIN** obeys the realm's *Forgot password* switch server-side.
- **MPIN policy:** 4-8 digits; repeated digits (1111) and runs (1234, 9876) are
  rejected everywhere an MPIN is set. An app-initiated (`kc_action`) Set MPIN
  can't silently replace an existing MPIN, and the MPIN required actions expose
  Keycloak's *Maximum Age of Authentication* setting.
- **Account enumeration:** MPIN login and Change MPIN give one generic error for
  unknown user / wrong MPIN. Email OTP, Forgot MPIN and the verification link
  deliberately say when no account / a disabled account / an unverified email is
  found (friendlier, but it reveals whether an email is registered).
- **CSRF/XSS:** forms post to Keycloak's `${url.loginAction}` (CSRF-protected);
  output is FreeMarker auto-escaped; the login method is whitelisted server-side
  before it's rendered. Logs carry usernames/ids, never submitted emails or codes.
- **Config, not hardcode:** every limit is an admin setting with safe defaults
  and clamping.

## Compatibility
**Keycloak 26.8.3 or newer**, Quarkus distribution, Maven. Built/verified against
26.8.3. The jar does not work on older versions (e.g. 26.7.2): the verification
link uses `AuthenticationSessionModel.resetAuthentication()`, added in 26.8.3. Java 17 bytecode (runs on Keycloak's Java 21); set
`<maven.compiler.release>21</maven.compiler.release>` to build for 21.
