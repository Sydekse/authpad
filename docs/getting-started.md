# Getting Started

authpad is an embeddable Go authentication library (better-auth-style) with optional internal IdP (profiles, roles, groups).

## Install

```bash
go get github.com/Sydekse/authpad@v0.3.0
```

## Quick start

1. Set environment variables (copy [`.env.example`](../.env.example)).
2. Run migrations:

```bash
go run ./cmd/migrate
```

3. Embed in your chi server:

```go
cfg := auth.LoadFromEnv()
a, err := auth.New(cfg)
if err != nil { log.Fatal(err) }
defer a.Close()

r := chi.NewRouter()
a.Mount(r, "/api/v1")
http.ListenAndServe(":8080", r)
```

Or run the reference server:

```bash
go run ./cmd/example
```

Same-database auth + IdP ledgers:

```go
err := auth.MigrateWithOptions(ctx, dsn, dsn, auth.MigrationOptions{
    AuthTable: "schema_migrations_auth",
    IdPTable:  "schema_migrations_idp",
})
```

## Required configuration

| Field | Description |
|-------|-------------|
| `AUTH_DATABASE_URL` | PostgreSQL URL for auth tables |
| `IDP_DATABASE_URL` | PostgreSQL URL for profile/roles (optional but recommended; defaults to the auth DSN) |
| `SESSION_SECRET` | Required in production (32+ chars). Also the key that encrypts TOTP secrets: without it TOTP enrollment is refused, and changing it stops every enrolled authenticator from working |

## Developer-defined roles

Set `ROLES=admin,member,support` or pass `Roles` in code:

```go
cfg.Roles = []auth.RoleDefinition{
    {Name: "admin", Description: "Administrator"},
    {Name: "member", Description: "Default user"},
}
```

Roles are seeded at startup (no hardcoded SQL seeds).

Those `Config.Roles` are **global** IdP roles. Organization roles (`owner` / `admin` / `member`, plus any you add per org) are a separate catalog — see [tenancy.md](tenancy.md).

## Custom profile schema

```go
cfg.ProfileSchema = auth.ProfileSchema{
    Fields: []auth.ProfileField{
        {Name: "phone", Type: auth.FieldTypeString, Required: false},
        {Name: "company", Type: auth.FieldTypeString, Required: true},
    },
}
```

Signup body:

```json
{
  "email": "user@example.com",
  "password": "secure-password",
  "profile": {
    "name": "Jane Doe",
    "phone": "+15551234567",
    "company": "Acme"
  }
}
```

Custom fields are stored in `users_profile.metadata` JSONB and validated at runtime. See [schema.md](schema.md).

## Optional company tenancy

Requires IdP. Off by default.

```go
cfg.Tenancy.Enabled = true
cfg.Tenancy.AllowCreateOrganization = true
cfg.Tenancy.AllowPersonalAccounts = true
cfg.Tenancy.MaxMembershipsPerUser = 0 // unlimited; use 1 for single-home
```

Mounted when enabled: `POST/GET /organizations`, members (including `PATCH`/`DELETE` to change or remove a role), per-org roles/departments/levels, org invites, `POST /session/organization`.

Each organization has its own role catalog (seeded `owner`/`admin`/`member`), departments, and levels. `Tenancy.OrgRoles` is the seed list for new orgs, not a process-wide allowlist. Seed a platform company with `EnsureOrganization`.

Company-mode signup (`RequireOnSignup`) must create an organization (`organization_name`) or accept `org_invite_token`. Session and `/account` include `organization` and `org_role` when an org is active.

Full HTTP table, invite payload, and host helpers: [tenancy.md](tenancy.md).

## Replacing public signup

```go
cfg.DisablePublicSignup = true
r.Post("/api/v1/auth/signup", mySignup)
a.Mount(r, "/api/v1")
```

Google/GitHub OAuth and magic links then sign in only existing accounts; they no longer create one.

Use `a.CreateAccount` and `a.AssignRole` in `mySignup`. If the signup form includes a company, call `CreateOrganization` then `SwitchActiveOrganization`. Overlapping host routes should be listed in `cfg.SkipHTTPPaths` (for example `"/admin/roles"`).
