package auth_test

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

func newOAuthEnvWith(t *testing.T, tweak func(*auth.Config)) (*auth.Auth, http.Handler, *fakeProvider) {
	t.Helper()
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.OAuth.GoogleClientID, c.OAuth.GoogleClientSecret = "google-client", "google-secret"
		c.OAuth.GitHubClientID, c.OAuth.GitHubClientSecret = "github-client", "github-secret"
		tweak(c)
	})
	p := &fakeProvider{}
	orig := http.DefaultTransport
	http.DefaultTransport = p
	t.Cleanup(func() { http.DefaultTransport = orig })
	return a, mounted(a), p
}

func TestOAuthHonorsDisablePublicSignup(t *testing.T) {
	a, h, p := newOAuthEnvWith(t, func(c *auth.Config) { c.DisablePublicSignup = true })

	t.Run("new identity is refused", func(t *testing.T) {
		email := uniqueEmail()
		p.googleUser(uuid.NewString(), email, true)
		rec := oauthSignIn(t, h, "google")
		if got := sessionUser(t, a, rec); got != uuid.Nil {
			t.Fatalf("OAuth signed a new identity in as %s with public signup disabled", got)
		}
		if n := countRows(t, `SELECT count(*) FROM users_auth WHERE lower(email) = lower($1)`, email); n != 0 {
			t.Fatal("OAuth created an account with public signup disabled")
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "OAUTH_FAILED") {
			t.Fatalf("refused sign-in = %d %s, want 400 OAUTH_FAILED", rec.Code, rec.Body.String())
		}
	})

	t.Run("existing verified account signs in", func(t *testing.T) {
		email := uniqueEmail()
		owner := passwordAccount(t, a, email, true)
		p.googleUser(uuid.NewString(), email, true)
		rec := oauthSignIn(t, h, "google")
		if got := sessionUser(t, a, rec); got != owner {
			t.Fatalf("verified account signed in as %s, want %s (status %d %s)", got, owner, rec.Code, rec.Body.String())
		}
	})

	t.Run("linked account signs in", func(t *testing.T) {
		owner := passwordAccount(t, a, uniqueEmail(), true)
		githubID := rand.IntN(1 << 40)
		execSQL(t, `INSERT INTO oauth_accounts (user_id, provider, provider_account_id) VALUES ($1, 'github', $2)`, owner, fmt.Sprint(githubID))
		// The provider now reports an address no account has, so only the link can match.
		p.githubUserWith(githubID, "", fmt.Sprintf(`[{"email":%q,"primary":true,"verified":true}]`, uniqueEmail()))
		rec := oauthSignIn(t, h, "github")
		if got := sessionUser(t, a, rec); got != owner {
			t.Fatalf("linked account signed in as %s, want %s (status %d %s)", got, owner, rec.Code, rec.Body.String())
		}
	})
}
