package auth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// resetMailer captures password reset links.
type resetMailer struct {
	mu    sync.Mutex
	links []string
}

func (m *resetMailer) SendPasswordReset(_, link string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.links = append(m.links, link)
	return nil
}
func (m *resetMailer) SendEmailVerification(string, string) error  { return nil }
func (m *resetMailer) SendInvitation(string, string, string) error { return nil }

type resetEnv struct {
	a    *auth.Auth
	h    http.Handler
	mail *resetMailer
	conn *pgx.Conn
}

func newResetEnv(t *testing.T) *resetEnv {
	t.Helper()
	dsn := testDSN(t)
	ctx := context.Background()
	if err := auth.MigrateWithOptions(ctx, dsn, dsn, auth.MigrationOptions{AuthTable: "schema_migrations_auth", IdPTable: "schema_migrations_idp"}); err != nil {
		t.Fatal(err)
	}
	mail := &resetMailer{}
	cfg := auth.DefaultConfig()
	cfg.AuthDatabaseURL, cfg.IdPDatabaseURL = dsn, dsn
	cfg.Security.CSRFEnabled = true
	cfg.Security.RateLimitRPM = 0
	cfg.Security.SessionSecret = "integration-test-session-secret-32chars"
	cfg.Pages.ResetPasswordURL = "https://app.example.com/reset-password"
	cfg.Mailer = mail
	a, err := auth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	return &resetEnv{a: a, h: mounted(a), mail: mail, conn: conn}
}

// do sends a request with a matching CSRF pair; auth adds a session cookie or bearer header.
func (e *resetEnv) do(method, path, body string, auth func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-csrf"})
	req.Header.Set("X-CSRF-Token", "test-csrf")
	if auth != nil {
		auth(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func withBearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func withCookie(c *http.Cookie) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(c) }
}

func sessionCookieOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session" && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie in response: %s", rec.Body.String())
	return nil
}

// account creates a password account; its CreateAccountResult.Token is a live session.
func (e *resetEnv) account(t *testing.T) (string, *auth.CreateAccountResult) {
	t.Helper()
	email := fmt.Sprintf("reset-%s@example.com", uuid.NewString())
	res, err := e.a.CreateAccount(context.Background(), auth.CreateAccountRequest{
		Email: email, Password: "password1", Profile: map[string]any{"name": "Reset User"},
	}, "127.0.0.1", "t")
	if err != nil || res.Token == "" {
		t.Fatalf("create account: %v", err)
	}
	return email, res
}

func (e *resetEnv) login(email, password string) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":%q}`, email, password), nil)
}

// requestReset asks for a reset email and returns the token from its link.
func (e *resetEnv) requestReset(t *testing.T, email string) string {
	t.Helper()
	if rec := e.do(http.MethodPost, "/api/v1/auth/password/reset-request", fmt.Sprintf(`{"email":%q}`, email), nil); rec.Code != http.StatusOK {
		t.Fatalf("reset-request = %d %s", rec.Code, rec.Body.String())
	}
	e.mail.mu.Lock()
	defer e.mail.mu.Unlock()
	if len(e.mail.links) == 0 {
		t.Fatal("no reset email sent")
	}
	link, err := url.Parse(e.mail.links[len(e.mail.links)-1])
	if err != nil {
		t.Fatal(err)
	}
	return link.Query().Get("token")
}

func (e *resetEnv) reset(token, newPassword string) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, "/api/v1/auth/password/reset", fmt.Sprintf(`{"token":%q,"new_password":%q}`, token, newPassword), nil)
}

func (e *resetEnv) passwordHash(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	var hash string
	if err := e.conn.QueryRow(context.Background(), `SELECT password_hash FROM credentials WHERE user_id = $1`, userID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestPasswordResetRevokesEverySession(t *testing.T) {
	e := newResetEnv(t)
	email, acct := e.account(t)
	login := e.login(email, "password1")
	if login.Code != http.StatusOK {
		t.Fatalf("login = %d %s", login.Code, login.Body.String())
	}
	cookie := sessionCookieOf(t, login)

	token := e.requestReset(t, email)
	if rec := e.reset(token, "correct horse battery"); rec.Code != http.StatusNoContent {
		t.Fatalf("reset = %d %s", rec.Code, rec.Body.String())
	}

	if rec := e.do(http.MethodGet, "/api/v1/auth/session", "", withBearer(acct.Token)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bearer session from before the reset = %d, want 401", rec.Code)
	}
	if rec := e.do(http.MethodGet, "/api/v1/auth/session", "", withCookie(cookie)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie session from before the reset = %d, want 401", rec.Code)
	}
	if rec := e.login(email, "correct horse battery"); rec.Code != http.StatusOK {
		t.Fatalf("login with new password = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.login(email, "password1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("login with old password = %d, want 401", rec.Code)
	}
}

func TestPasswordResetBurnsEveryOutstandingToken(t *testing.T) {
	e := newResetEnv(t)
	email, acct := e.account(t)
	first := e.requestReset(t, email)
	second := e.requestReset(t, email)
	if first == second {
		t.Fatal("test setup: expected two distinct reset tokens")
	}

	if rec := e.reset(first, "correct horse battery"); rec.Code != http.StatusNoContent {
		t.Fatalf("reset = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.reset(first, "another long passphrase"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_OR_EXPIRED_TOKEN") {
		t.Fatalf("reusing the spent token = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.reset(second, "another long passphrase"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_OR_EXPIRED_TOKEN") {
		t.Fatalf("older sibling token after a reset = %d %s, want 400", rec.Code, rec.Body.String())
	}
	var left int
	if err := e.conn.QueryRow(context.Background(), `SELECT count(*) FROM password_reset_tokens WHERE user_id = $1`, acct.UserID).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("%d reset tokens left for the user, want 0", left)
	}
}

func TestPasswordResetRefusesInactiveAccount(t *testing.T) {
	e := newResetEnv(t)
	for _, status := range []string{"locked", "suspended", "pending_deletion"} {
		t.Run(status, func(t *testing.T) {
			email, acct := e.account(t)
			token := e.requestReset(t, email)
			before := e.passwordHash(t, acct.UserID)
			if err := e.a.SetUserStatus(context.Background(), acct.UserID, status); err != nil {
				t.Fatal(err)
			}

			rec := e.reset(token, "correct horse battery")
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ACCOUNT_INACTIVE") {
				t.Fatalf("reset on %s account = %d %s, want 403 ACCOUNT_INACTIVE", status, rec.Code, rec.Body.String())
			}
			if e.passwordHash(t, acct.UserID) != before {
				t.Fatalf("password of a %s account changed", status)
			}
		})
	}
}

func TestPasswordResetTokenIsSingleUseUnderConcurrency(t *testing.T) {
	e := newResetEnv(t)
	email, _ := e.account(t)
	token := e.requestReset(t, email)

	const n = 6
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = e.reset(token, fmt.Sprintf("concurrent passphrase %d", i)).Code
		}()
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for _, c := range codes {
		if c == http.StatusNoContent {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d of %d concurrent resets with one token succeeded, want 1 (codes %v)", succeeded, n, codes)
	}
}

func sessionBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("session = %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// Script on the page cannot read an HttpOnly cookie; /auth/session must not hand it over.
func TestSessionCheckKeepsCookieTokenOutOfBody(t *testing.T) {
	e := newResetEnv(t)
	email, _ := e.account(t)
	cookie := sessionCookieOf(t, e.login(email, "password1"))

	rec := e.do(http.MethodGet, "/api/v1/auth/session", "", withCookie(cookie))
	body := sessionBody(t, rec)
	if _, ok := body["token"]; ok {
		t.Fatalf("cookie caller got a token field: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), cookie.Value) {
		t.Fatal("cookie session token appears in the response body")
	}
	if body["valid"] != true {
		t.Fatalf("session should still be valid: %s", rec.Body.String())
	}
}

func TestSessionCheckReturnsTokenToBearerCaller(t *testing.T) {
	e := newResetEnv(t)
	_, acct := e.account(t)
	body := sessionBody(t, e.do(http.MethodGet, "/api/v1/auth/session", "", withBearer(acct.Token)))
	if body["token"] != acct.Token {
		t.Fatalf("bearer caller token = %v, want its own token", body["token"])
	}
}

func TestAuthResponsesAreNotCacheable(t *testing.T) {
	e := newResetEnv(t)
	email, acct := e.account(t)
	cookie := sessionCookieOf(t, e.login(email, "password1"))

	cases := []struct {
		name, method, path, body string
		auth                     func(*http.Request)
		want                     int
	}{
		{"session via cookie", http.MethodGet, "/api/v1/auth/session", "", withCookie(cookie), http.StatusOK},
		{"session via bearer", http.MethodGet, "/api/v1/auth/session", "", withBearer(acct.Token), http.StatusOK},
		{"session without auth", http.MethodGet, "/api/v1/auth/session", "", nil, http.StatusUnauthorized},
		{"login", http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"password1"}`, email), nil, http.StatusOK},
		{"reset request", http.MethodPost, "/api/v1/auth/password/reset-request", fmt.Sprintf(`{"email":%q}`, email), nil, http.StatusOK},
		{"mfa factors", http.MethodGet, "/api/v1/auth/mfa", "", withCookie(cookie), http.StatusOK},
		{"account", http.MethodGet, "/api/v1/account", "", withCookie(cookie), http.StatusOK},
		{"account sessions", http.MethodGet, "/api/v1/account/sessions", "", withCookie(cookie), http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := e.do(tc.method, tc.path, tc.body, tc.auth)
			if rec.Code != tc.want {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("Pragma"); got != "no-cache" {
				t.Errorf("Pragma = %q, want no-cache", got)
			}
		})
	}
}
