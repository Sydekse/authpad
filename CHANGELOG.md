# Changelog

## Unreleased

- **Fix:** MFA login accepts a code from a confirmed TOTP factor. In every release since 0.1.0, the login check read factors without their secret, so `CompleteMFA` and `POST /auth/mfa/challenge` rejected every valid code and only recovery codes worked.
- **Security fix:** Login fails closed when it cannot read a user's MFA factors. Before, `Login`, `POST /auth/login`, and OAuth sign-in treated a factor read error as "no MFA" and issued a full session. A NULL `verified` or `created_at` on any factor caused such an error. Now they refuse the sign-in with a server error, and the factor read treats a NULL `verified` as unconfirmed.

## 0.3.0

- Account lock: `POST /admin/users/{id}/lock` and `/unlock`. Locked password and OAuth sign-in return `ACCOUNT_LOCKED`. Unlock only clears `locked`, not `suspended`.
- Organization owners and admins can change or remove an existing member’s role (`PATCH` / `DELETE /organizations/{slug}/members/{userId}`). The last owner cannot be removed. Admins cannot change owners or admins, or assign `admin`.
- `SESSION_STAFF_IDLE_TIMEOUT` and `Tenancy.StaffOrgRoles`. Staff sessions idle out on that window, including remember-me. Zero leaves the normal idle timeout.
- Password verify accepts imported bcrypt hashes (`$2a$`, `$2b$`, `$2y$`).
- Host helpers for login, MFA, account import, status, and session revoke (`LockAccount`, `UnlockAccount`, `Login`, `ImportAccount`, and related calls).

## 0.2.0

- Per-organization roles, departments, and levels
- Organization invitations carry a JSON payload; memberships may reference a department and level
- Host API: EnsureOrganization, org structure CRUD, invite/accept, RequireOrgMember / RequireOrgRole
- Org invite policy hook for host-specific invite hierarchies

## 0.1.1

- Security: service-key checks and CSRF cookie comparison use constant-time equality
- Hosts can replace Resend for password-reset and verification mail, not only invitations
- Redeeming an already-used invitation now fails instead of reporting success
- Removed unused `ValidateConfigProduction` (production page checks live in `Validate`)
- Stopped shipping compiled `server` and `out` binaries in the module zip

## 0.1.0

- Security: CSRF no longer bypasses on an unvalidated Bearer header or empty service key
- Security: OAuth return URLs must pass AllowedRedirects or ValidateReturnURL; state is one-time; session cookies are set without putting tokens in query strings
- Security: login and OAuth challenge MFA when a verified factor exists
- Security: WebAuthn registration returns 501 until attestation is implemented
- Security: signup/login/delete hooks fail the request; self-assign cannot take AdminRoleName
- Host API: IdentityFromRequest, RequireUser, cookies, CSRF, CreateAccount, AssignRole, HashToken, MigrationOptions
- Optional generic invitations (`AUTHPAD_INVITATIONS_ENABLED`)
- Optional workspace-style company tenancy (`AUTHPAD_TENANCY_ENABLED`)
- Hosts can skip overlapping routes with `SkipHTTPPaths`
- Canonical module path `github.com/Sydekse/authpad`
- Every embedded migration ships an accompanying down migration
