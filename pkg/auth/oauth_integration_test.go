package auth_test

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

// fakeProvider answers the Google and GitHub OAuth endpoints in place of the network.
type fakeProvider struct {
	google       string
	githubUser   string
	githubEmails string
}

func (p *fakeProvider) RoundTrip(req *http.Request) (*http.Response, error) {
	var body string
	switch req.URL.Host + req.URL.Path {
	case "oauth2.googleapis.com/token", "github.com/login/oauth/access_token":
		body = `{"access_token":"provider-access-token"}`
	case "www.googleapis.com/oauth2/v2/userinfo":
		body = p.google
	case "api.github.com/user":
		body = p.githubUser
	case "api.github.com/user/emails":
		body = p.githubEmails
	default:
		return nil, fmt.Errorf("unexpected provider request: %s", req.URL)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func newOAuthEnv(t *testing.T) (*auth.Auth, http.Handler, *fakeProvider) {
	t.Helper()
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Roles = []auth.RoleDefinition{{Name: "admin"}}
		c.OAuth.GoogleClientID, c.OAuth.GoogleClientSecret = "google-client", "google-secret"
		c.OAuth.GitHubClientID, c.OAuth.GitHubClientSecret = "github-client", "github-secret"
	})
	p := &fakeProvider{}
	orig := http.DefaultTransport
	http.DefaultTransport = p
	t.Cleanup(func() { http.DefaultTransport = orig })
	return a, mounted(a), p
}

func (p *fakeProvider) googleUser(id, email string, verified bool) {
	p.google = fmt.Sprintf(`{"id":%q,"email":%q,"verified_email":%t,"name":"Google User"}`, id, email, verified)
}

func (p *fakeProvider) githubUserWith(id int, profileEmail, emails string) {
	p.githubUser = fmt.Sprintf(`{"id":%d,"login":"octocat","email":%q}`, id, profileEmail)
	p.githubEmails = emails
}

// oauthSignIn starts a sign-in with provider and returns the callback's response.
func oauthSignIn(t *testing.T, h http.Handler, provider string) *httptest.ResponseRecorder {
	t.Helper()
	start := send(h, http.MethodGet, "/api/v1/auth/oauth/"+provider+"?redirect_uri=https://app.example.com/callback", "", nil)
	if start.Code != http.StatusFound {
		t.Fatalf("start %s sign-in = %d %s", provider, start.Code, start.Body.String())
	}
	loc, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := url.QueryEscape(loc.Query().Get("state"))
	return send(h, http.MethodGet, "/api/v1/auth/oauth/"+provider+"/callback?code=provider-code&state="+state, "", start.Result().Cookies())
}

// sessionUser returns the user rec signed in, or uuid.Nil when it set no live session.
func sessionUser(t *testing.T, a *auth.Auth, rec *httptest.ResponseRecorder) uuid.UUID {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session" && c.Value != "" {
			req.AddCookie(c)
		}
	}
	id, err := a.IdentityFromRequest(req)
	if err != nil || id == nil {
		return uuid.Nil
	}
	return id.UserID
}

func passwordAccount(t *testing.T, a *auth.Auth, email string, verified bool) uuid.UUID {
	t.Helper()
	res, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{
		Email: email, Password: "password1", Profile: map[string]any{"name": "Password User"},
		EmailVerified: verified, SkipSession: true,
	}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return res.UserID
}

func TestOAuthRejectsUnverifiedProviderEmail(t *testing.T) {
	a, h, p := newOAuthEnv(t)
	cases := []struct {
		name, provider string
		answer         func(victim string)
	}{
		{"google verified_email false", "google", func(victim string) {
			p.googleUser(uuid.NewString(), victim, false)
		}},
		{"github profile email unverified", "github", func(victim string) {
			p.githubUserWith(rand.IntN(1<<40), victim, fmt.Sprintf(
				`[{"email":"octocat-%d@users.example","primary":true,"verified":true},{"email":%q,"primary":false,"verified":false}]`, rand.IntN(1<<40), victim))
		}},
		{"github primary email unverified", "github", func(victim string) {
			p.githubUserWith(rand.IntN(1<<40), "", fmt.Sprintf(`[{"email":%q,"primary":true,"verified":false}]`, victim))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			email := uniqueEmail()
			victim := passwordAccount(t, a, email, true)
			c.answer(email)
			rec := oauthSignIn(t, h, c.provider)
			if got := sessionUser(t, a, rec); got == victim {
				t.Fatalf("an unverified %s email signed in to the account that owns it", c.provider)
			}
			if n := countRows(t, `SELECT count(*) FROM oauth_accounts WHERE user_id = $1`, victim); n != 0 {
				t.Fatalf("an unverified %s email was linked to the account that owns it", c.provider)
			}
		})
	}
}

func TestOAuthDoesNotLinkAccountWithUnverifiedEmail(t *testing.T) {
	a, h, p := newOAuthEnv(t)
	email := uniqueEmail()
	squatter := passwordAccount(t, a, email, false)
	p.googleUser(uuid.NewString(), email, true)

	rec := oauthSignIn(t, h, "google")
	if got := sessionUser(t, a, rec); got == squatter {
		t.Fatal("OAuth signed in to a password account whose email was never verified")
	}
	if n := countRows(t, `SELECT count(*) FROM oauth_accounts WHERE user_id = $1`, squatter); n != 0 {
		t.Fatal("OAuth linked a password account whose email was never verified")
	}
	if n := countRows(t, `SELECT count(*) FROM users_auth WHERE id = $1 AND email_verified`, squatter); n != 0 {
		t.Fatal("OAuth marked a password account's email verified")
	}
}

func TestOAuthLinksVerifiedEmail(t *testing.T) {
	a, h, p := newOAuthEnv(t)
	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			email := uniqueEmail()
			owner := passwordAccount(t, a, email, true)
			if provider == "google" {
				p.googleUser(uuid.NewString(), email, true)
			} else {
				p.githubUserWith(rand.IntN(1<<40), email, fmt.Sprintf(`[{"email":%q,"primary":true,"verified":true}]`, email))
			}
			rec := oauthSignIn(t, h, provider)
			if got := sessionUser(t, a, rec); got != owner {
				t.Fatalf("verified %s email signed in as %s, want %s (status %d %s)", provider, got, owner, rec.Code, rec.Body.String())
			}
		})
	}
}
