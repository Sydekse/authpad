# Compliance

## OWASP hardening

- Argon2id password hashing with optional pepper (`PEPPER_KEY`)
- Configurable password policy (`PASSWORD_MIN_LENGTH`, etc.)
- Rate limiting per IP (`RATE_LIMIT_RPM`, `RATE_LIMIT_BURST`)
- Redis-backed rate limiting when `REDIS_URL` is set
- CSRF protection on state-changing cookie-auth endpoints
- Secure session cookies (`COOKIE_SECURE`, `COOKIE_DOMAIN`)

## Audit logging

Security events are written to `auth_audit_logs` and `idp_audit_logs`:

- Login, logout, failed auth
- Password reset, email verification
- MFA enroll/remove
- Profile updates, role changes
- Account delete/export

Endpoints:

- `GET /api/v1/account/audit` — current user's logs
- `GET /api/v1/admin/audit` — admin-only recent logs

## Email verification

Enable with `REQUIRE_EMAIL_VERIFICATION=true`. Unverified users cannot log in when enabled.

## Session hardening

Configure via env or `SessionConfig`:

- `SESSION_TTL` — default session lifetime
- `SESSION_IDLE_TIMEOUT` — revoke after inactivity (remember-me skips this)
- `SESSION_STAFF_IDLE_TIMEOUT` — shorter idle for staff sessions. Zero disables it. Remember-me does not skip it
- `AUTHPAD_TENANCY_STAFF_ROLES` — org roles treated as staff (default `owner`, `admin`). The global admin role is always staff
- `SESSION_MAX_LIFETIME` — absolute cap
- Session rotation on interval (when configured)

Account lock (global admin, `AdminRoleName`):

- `POST /api/v1/admin/users/{id}/lock` — status `locked`, all sessions revoked. An admin cannot lock themselves
- `POST /api/v1/admin/users/{id}/unlock` — only when status is `locked` (does not clear `suspended`)
- Password login with the correct password returns `403 ACCOUNT_LOCKED`. A wrong password stays `INVALID_CREDENTIALS`
- OAuth for a locked account fails with `account_locked`
- A leftover session is revoked on the next request

Host helpers: `LockAccount`, `UnlockAccount`. `SetUserStatus` also accepts `locked`.

Only an `active` account signs in or keeps a session. `SetUserStatus` to `suspended`, `pending_deletion` or `locked` revokes every session, a leftover session of an inactive or deleted account is revoked on its next request, and OAuth refuses such accounts.

Device management:

- `GET /api/v1/account/sessions`
- `DELETE /api/v1/account/sessions/{id}`
- `POST /api/v1/auth/logout-all`

## MFA

- List factors: `GET /api/v1/auth/mfa`
- TOTP: `POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/verify`
- TOTP secrets are stored encrypted (AES-256-GCM, key derived from `SESSION_SECRET` with HKDF-SHA256). A secret stored in plaintext by an older release still works and is encrypted the next time it accepts a code
- An enrolled factor counts only after `POST /api/v1/auth/mfa/verify` accepts a code from it. That response carries 8 new `recovery_codes` (80 bits each, stored as HMAC-SHA256 keyed from `SESSION_SECRET`), which replace the user's earlier ones; starting an enrollment leaves existing codes alone. `/auth/mfa/verify` is rate limited
- Each TOTP code is accepted once: a code for the same or an earlier 30-second step than the last accepted one is refused
- Login challenge (`POST /api/v1/auth/mfa/challenge`): a session may try 5 codes, and the 5th wrong one revokes it (`401 MFA_ATTEMPTS_EXCEEDED`). Passing the challenge replaces the session token: the response's `token` and `Set-Cookie` carry the new one, and the pre-MFA token stops working
- WebAuthn (simplified): register begin/finish endpoints
- Remove factor: `DELETE /api/v1/auth/mfa/{id}`

## GDPR

- `DELETE /api/v1/account` — anonymizes auth user, clears profile, revokes sessions, and removes the password, OAuth links, MFA factors and recovery codes, reset and verification tokens, global roles, groups and organization memberships
- `GET /api/v1/account/export` — JSON export of account, profile, roles, sessions, audit logs

## Service-to-service auth

Set `SERVICE_KEY` and pass `X-Service-Key` header to access IdP user endpoints and admin APIs without a user session.

## IdP authorization

`GET /api/v1/idp/users/{id}` requires: same user, admin role, or valid service key. A session still waiting for its MFA code counts as none of these, here and on `/admin/*`.
