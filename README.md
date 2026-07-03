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
│   ├── credential/            MpinCredential{Model,Data,SecretData,Provider,Factory}, MpinHash
│   ├── otp/                   SecureOtp, EmailOtpService              — email OTP lifecycle
│   ├── config/                MultiAuthConfig                        — typed admin config
│   └── requiredaction/        Set/Change/Reset MPIN required actions
└── src/main/resources/
    ├── META-INF/services/…    SPI registrations (authenticator, required actions, credential)
    ├── META-INF/keycloak-themes.json
    └── theme/multi-auth/
        ├── login/  theme.properties, multi-auth-login.ftl, multi-auth-mpin-config.ftl,
        │           messages/, resources/css/multi-auth.css, resources/js/multi-auth.js
        └── email/  html/ + text/ email-otp.ftl, messages/
```

---

## 1. Build

```bash
mvn clean package -DskipTests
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

## 4. Admin configuration (per execution)

Gear icon on the *Multi-Auth Login* execution:

| Setting | Default | Meaning |
|---|---|---|
| Enable Username + Password | on | show/accept password login |
| Enable Username + MPIN | on | show/accept MPIN login |
| Enable Email + OTP | on | show/accept email OTP login |
| MPIN length (4–8) | 6 | UI hint / input length |
| OTP length | 6 | digits in the emailed code |
| OTP expiry (seconds) | 300 | code validity |
| OTP max attempts | 3 | wrong entries before invalidation |
| OTP resend cooldown (seconds) | 30 | wait between sends |
| OTP max resends | 3 | resends per login attempt |
| Email OTP only for verified emails | on | require verified email |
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

- **No plaintext secrets:** MPIN is PBKDF2-SHA512 (210k iters, per-user salt);
  OTP is salted-SHA-256 in the auth session only. Both compared constant-time.
- **Brute force:** password path uses Keycloak's built-in checks; MPIN and OTP
  failures call the `BruteForceProtector` and emit `INVALID_USER_CREDENTIALS`
  events, so realm brute-force detection applies to all three.
- **OTP hardening:** cryptographic RNG, one-time use (cleared on success),
  automatic expiry, capped attempts, resend cooldown + cap, per-user binding
  (replay-safe within the login attempt).
- **No enumeration:** email OTP always reports "code sent"; MPIN/password use
  generic errors.
- **CSRF/XSS:** forms post to Keycloak's `${url.loginAction}` (CSRF-protected);
  all output goes through FreeMarker auto-escaping. No inline secrets in logs.
- **Config, not hardcode:** every limit is an admin setting with safe defaults
  and clamping.

## Compatibility
Keycloak 26+, Quarkus distribution, Maven. Built/verified against Keycloak
26.2.0. Java 17 bytecode (runs on Keycloak's Java 21); set
`<maven.compiler.release>21</maven.compiler.release>` to build for 21.
