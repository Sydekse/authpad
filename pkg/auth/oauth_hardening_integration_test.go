package auth_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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

const oauthStateCookie = "oauth_state"

// oauthStart begins a sign-in in a fresh browser and returns the callback the
// provider would send that browser to, and the cookies the browser now holds.
func oauthStart(t *testing.T, h http.Handler, provider string) (string, []*http.Cookie) {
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
	return "/api/v1/auth/oauth/" + provider + "/callback?code=provider-code&state=" + state, start.Result().Cookies()
}

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOAuthCallbackNeedsTheBrowserThatStartedIt(t *testing.T) {
	a, h, p := newOAuthEnvWith(t, func(c *auth.Config) {
		c.Session.CookieSecure = true
		c.Session.CookieDomain = "example.com"
	})
	const callbackPath = "/api/v1/auth/oauth/google/callback"

	t.Run("start sets a short-lived cookie scoped to the callback", func(t *testing.T) {
		start := send(h, http.MethodGet, "/api/v1/auth/oauth/google?redirect_uri=https://app.example.com/callback", "", nil)
		c := findCookie(start, oauthStateCookie)
		if c == nil || c.Value == "" {
			t.Fatalf("start set no %s cookie", oauthStateCookie)
		}
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || !c.Secure || c.Domain != "example.com" ||
			c.Path != callbackPath || c.MaxAge <= 0 || c.MaxAge > 600 {
			t.Fatalf("%s cookie = %+v", oauthStateCookie, c)
		}
	})

	t.Run("callback from another browser is refused without spending the state", func(t *testing.T) {
		p.googleUser(uuid.NewString(), uniqueEmail(), true)
		callback, cookies := oauthStart(t, h, "google")
		forged := send(h, http.MethodGet, callback, "", nil)
		if got := sessionUser(t, a, forged); got != uuid.Nil {
			t.Fatalf("a browser that never started sign-in was signed in as %s", got)
		}
		if forged.Code != http.StatusBadRequest || !strings.Contains(forged.Body.String(), "OAUTH_FAILED") {
			t.Fatalf("forged callback = %d %s, want 400 OAUTH_FAILED", forged.Code, forged.Body.String())
		}
		if got := sessionUser(t, a, send(h, http.MethodGet, callback, "", cookies)); got == uuid.Nil {
			t.Fatal("the refused callback spent the state of the browser that started sign-in")
		}
	})

	t.Run("callback carrying another sign-in's cookie is refused", func(t *testing.T) {
		p.googleUser(uuid.NewString(), uniqueEmail(), true)
		callback, _ := oauthStart(t, h, "google")
		_, otherCookies := oauthStart(t, h, "google")
		if got := sessionUser(t, a, send(h, http.MethodGet, callback, "", otherCookies)); got != uuid.Nil {
			t.Fatalf("a browser in the middle of its own sign-in was signed in as %s", got)
		}
	})

	t.Run("callback clears the cookie", func(t *testing.T) {
		p.googleUser(uuid.NewString(), uniqueEmail(), true)
		callback, cookies := oauthStart(t, h, "google")
		rec := send(h, http.MethodGet, callback, "", cookies)
		if sessionUser(t, a, rec) == uuid.Nil {
			t.Fatalf("sign-in failed: %d %s", rec.Code, rec.Body.String())
		}
		c := findCookie(rec, oauthStateCookie)
		if c == nil || c.MaxAge >= 0 || c.Path != callbackPath || c.Domain != "example.com" {
			t.Fatalf("callback did not clear the %s cookie: %+v", oauthStateCookie, c)
		}
	})
}

// tokenRequests records the form of each token request before passing it on.
type tokenRequests struct {
	next  http.RoundTripper
	forms []url.Values
}

func (r *tokenRequests) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/token") || strings.HasSuffix(req.URL.Path, "/access_token") {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		r.forms = append(r.forms, form)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return r.next.RoundTrip(req)
}

func TestOAuthUsesPKCE(t *testing.T) {
	a, h, p := newOAuthEnvWith(t, func(*auth.Config) {})
	tokens := &tokenRequests{next: http.DefaultTransport}
	http.DefaultTransport = tokens
	t.Cleanup(func() { http.DefaultTransport = tokens.next })

	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			if provider == "google" {
				p.googleUser(uuid.NewString(), uniqueEmail(), true)
			} else {
				p.githubUserWith(rand.IntN(1<<40), "", fmt.Sprintf(`[{"email":%q,"primary":true,"verified":true}]`, uniqueEmail()))
			}
			start := send(h, http.MethodGet, "/api/v1/auth/oauth/"+provider+"?redirect_uri=https://app.example.com/callback", "", nil)
			loc, err := url.Parse(start.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			q := loc.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
				t.Fatalf("%s authorization URL has no S256 code challenge: %s", provider, loc)
			}

			tokens.forms = nil
			rec := send(h, http.MethodGet, "/api/v1/auth/oauth/"+provider+"/callback?code=provider-code&state="+url.QueryEscape(q.Get("state")), "", start.Result().Cookies())
			if sessionUser(t, a, rec) == uuid.Nil {
				t.Fatalf("sign-in failed: %d %s", rec.Code, rec.Body.String())
			}
			if len(tokens.forms) != 1 {
				t.Fatalf("%d token requests, want 1", len(tokens.forms))
			}
			verifier := tokens.forms[0].Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if len(verifier) < 43 || len(verifier) > 128 || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
				t.Fatalf("%s token request code_verifier %q does not answer the code challenge", provider, verifier)
			}
		})
	}
}
