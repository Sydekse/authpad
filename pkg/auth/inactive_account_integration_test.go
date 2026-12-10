package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

func sessionAccount(t *testing.T, a *auth.Auth) (uuid.UUID, []*http.Cookie) {
	t.Helper()
	res, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{
		Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "Session User"}, EmailVerified: true,
	}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return res.UserID, []*http.Cookie{{Name: "session", Value: res.Token}}
}

func TestSessionStopsWorkingWhenAccountIsInactive(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	for _, status := range []string{"suspended", "pending_deletion", "deleted"} {
		t.Run(status, func(t *testing.T) {
			userID, cookies := sessionAccount(t, a)
			if rec := send(h, http.MethodGet, "/api/v1/auth/session", "", cookies); rec.Code != http.StatusOK {
				t.Fatalf("session before = %d", rec.Code)
			}
			execSQL(t, `UPDATE users_auth SET status = $2::text, deleted_at = CASE WHEN $2::text = 'deleted' THEN NOW() END WHERE id = $1`, userID, status)
			if rec := send(h, http.MethodGet, "/api/v1/auth/session", "", cookies); rec.Code != http.StatusUnauthorized {
				t.Fatalf("session of a %s account = %d, want 401", status, rec.Code)
			}
		})
	}
}

func TestSuspendingAccountEndsItsSessions(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	h := mounted(a)
	userID, cookies := sessionAccount(t, a)
	if err := a.SetUserStatus(ctx, userID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetUserStatus(ctx, userID, "active"); err != nil {
		t.Fatal(err)
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/session", "", cookies); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session from before the suspension = %d after reactivation, want 401", rec.Code)
	}
}

func TestOAuthRefusesInactiveAccount(t *testing.T) {
	a, h, p := newOAuthEnv(t)
	ctx := context.Background()
	for _, status := range []string{"suspended", "pending_deletion"} {
		t.Run(status, func(t *testing.T) {
			p.googleUser(uuid.NewString(), uniqueEmail(), true)
			userID := sessionUser(t, a, oauthSignIn(t, h, "google"))
			if userID == uuid.Nil {
				t.Fatal("first OAuth sign-in failed")
			}
			if err := a.SetUserStatus(ctx, userID, status); err != nil {
				t.Fatal(err)
			}
			if err := a.RevokeAllSessions(ctx, userID); err != nil {
				t.Fatal(err)
			}
			oauthSignIn(t, h, "google")
			if n := countRows(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND NOT revoked`, userID); n != 0 {
				t.Fatalf("OAuth gave a %s account %d new session(s)", status, n)
			}
		})
	}
}

func TestDeletedAccountCannotSignBackInWithOAuth(t *testing.T) {
	a, h, p := newOAuthEnv(t)
	ctx := context.Background()
	p.googleUser(uuid.NewString(), uniqueEmail(), true)
	first := oauthSignIn(t, h, "google")
	userID := sessionUser(t, a, first)
	if userID == uuid.Nil {
		t.Fatal("first OAuth sign-in failed")
	}
	if err := a.AssignRole(ctx, userID, "admin"); err != nil {
		t.Fatal(err)
	}
	if rec := send(h, http.MethodDelete, "/api/v1/account", "", first.Result().Cookies()); rec.Code != http.StatusNoContent {
		t.Fatalf("delete account = %d %s", rec.Code, rec.Body.String())
	}

	again := oauthSignIn(t, h, "google")
	if got := sessionUser(t, a, again); got == userID {
		t.Fatal("OAuth signed back in to a deleted account")
	}
	if n := countRows(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND NOT revoked`, userID); n != 0 {
		t.Fatalf("deleted account has %d live session(s)", n)
	}
	if rec := send(h, http.MethodGet, "/api/v1/admin/roles", "", again.Result().Cookies()); rec.Code != http.StatusForbidden {
		t.Fatalf("OAuth after deletion reached /admin/roles = %d, want 403", rec.Code)
	}
}

func TestDeleteAccountRemovesSignInDataAndAccess(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Roles = []auth.RoleDefinition{{Name: "admin"}}
		c.Tenancy.Enabled = true
	})
	ctx := context.Background()
	h := mounted(a)
	userID, cookies := sessionAccount(t, a)
	confirmTOTP(t, a, userID)
	if _, err := a.CreateEmailVerificationToken(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if err := a.AssignRole(ctx, userID, "admin"); err != nil {
		t.Fatal(err)
	}
	org, err := a.EnsureOrganization(ctx, "del-"+uuid.NewString()[:8], "Deleted Member Org", uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddOrganizationMember(ctx, org.ID, userID, "admin"); err != nil {
		t.Fatal(err)
	}
	execSQL(t, `INSERT INTO oauth_accounts (user_id, provider, provider_account_id) VALUES ($1, 'google', $2)`, userID, uuid.NewString())
	execSQL(t, `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + interval '1 hour')`, userID, auth.HashToken(uuid.NewString()))
	execSQL(t, `WITH g AS (INSERT INTO groups (name) VALUES ($2) RETURNING id) INSERT INTO user_groups (user_id, group_id) SELECT $1, id FROM g`, userID, "group-"+uuid.NewString())

	if rec := send(h, http.MethodDelete, "/api/v1/account", "", cookies); rec.Code != http.StatusNoContent {
		t.Fatalf("delete account = %d %s", rec.Code, rec.Body.String())
	}
	for _, table := range []string{"oauth_accounts", "factors", "mfa_recovery_codes", "password_reset_tokens", "email_verification_tokens", "credentials", "user_roles", "user_groups", "organization_memberships"} {
		if n := countRows(t, fmt.Sprintf(`SELECT count(*) FROM %s WHERE user_id = $1`, table), userID); n != 0 {
			t.Errorf("deleted account still has %d row(s) in %s", n, table)
		}
	}
}
