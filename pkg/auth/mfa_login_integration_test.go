package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

func TestLoginAcceptsConfirmedTOTPCode(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email := fmt.Sprintf("totp-%s@example.com", uuid.NewString())
	created, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: email, Password: "password1", Profile: map[string]any{"name": "TOTP User"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	userID := created.UserID

	enroll, err := a.EnrollTOTP(ctx, userID, "Authenticator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfirmTOTP(ctx, userID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if !login.MFARequired {
		t.Fatal("login after confirming TOTP must require MFA")
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, wrongCode(nextCode(t, enroll.Secret))); err == nil {
		t.Fatal("wrong code completed MFA")
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatalf("valid code rejected: %v", err)
	}
}

func TestLoginRequiresMFAWhenSignCountIsNull(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email := fmt.Sprintf("totp-%s@example.com", uuid.NewString())
	created, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: email, Password: "password1", Profile: map[string]any{"name": "TOTP User"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	enroll, err := a.EnrollTOTP(ctx, created.UserID, "Authenticator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfirmTOTP(ctx, created.UserID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `UPDATE factors SET sign_count = NULL WHERE user_id = $1`, created.UserID); err != nil {
		t.Fatal(err)
	}
	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if !login.MFARequired {
		t.Fatal("a factor with a NULL sign_count let login skip MFA")
	}
}

func TestLoginRequiresMFAWhenFactorColumnsAreNull(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, _ := confirmedTOTPUser(t, a)
	pending, err := a.EnrollTOTP(ctx, userID, "Second authenticator")
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, `UPDATE factors SET verified = NULL, created_at = NULL WHERE id = $1`, pending.FactorID)
	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if !login.MFARequired {
		t.Fatal("a factor with NULL verified and created_at let login skip MFA")
	}
}

func TestLoginFailsClosedWhenFactorsCannotBeRead(t *testing.T) {
	a, cfg := testAuth(t)
	ctx := context.Background()
	email, userID, _ := confirmedTOTPUser(t, a)
	execSQL(t, `UPDATE factors SET created_at = 'infinity' WHERE user_id = $1`, userID)

	if login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test"); err == nil {
		t.Fatalf("login returned a session (mfa_required=%v) when factors could not be read", login.MFARequired)
	}

	body, _ := json.Marshal(map[string]any{"email": email, "password": "password1"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-csrf"})
	req.Header.Set("X-CSRF-Token", "test-csrf")
	rec := httptest.NewRecorder()
	mounted(a).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP login: status=%d body=%s, want 500", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.Session.CookieName && c.Value != "" {
			t.Fatal("HTTP login set a session cookie when factors could not be read")
		}
	}
}

// confirmedTOTPUser creates an account with one confirmed TOTP factor.
func confirmedTOTPUser(t *testing.T, a *auth.Auth) (string, uuid.UUID, *auth.TOTPEnrollment) {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("totp-%s@example.com", uuid.NewString())
	created, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: email, Password: "password1", Profile: map[string]any{"name": "TOTP User"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	enroll, err := a.EnrollTOTP(ctx, created.UserID, "Authenticator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfirmTOTP(ctx, created.UserID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
		t.Fatal(err)
	}
	return email, created.UserID, enroll
}

func execSQL(t *testing.T, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func currentCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func wrongCode(code string) string {
	b := []byte(code)
	b[0] = '0' + (b[0]-'0'+5)%10
	return string(b)
}

func TestLoginLeavesNoFullSessionWhenMarkingMFAPendingFails(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, _ := confirmedTOTPUser(t, a)
	fn := "refuse_mfa_pending_" + strings.ReplaceAll(userID.String(), "-", "")
	execSQL(t, fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'mfa_pending update refused'; END $$`, fn))
	execSQL(t, fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE OF mfa_pending ON sessions
		FOR EACH ROW WHEN (NEW.user_id = '%s' AND NEW.mfa_pending) EXECUTE FUNCTION %s()`, fn, userID, fn))
	t.Cleanup(func() {
		execSQL(t, fmt.Sprintf(`DROP TRIGGER %s ON sessions`, fn))
		execSQL(t, fmt.Sprintf(`DROP FUNCTION %s()`, fn))
	})

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err == nil && !login.MFARequired {
		t.Fatal("login skipped MFA for a user with an authenticator")
	}
	if n := countRows(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND NOT mfa_pending AND NOT revoked`, userID); n != 0 {
		t.Fatalf("login left %d full session(s) for a user with an authenticator", n)
	}
}

func TestMagicLinkRequiresMFAForAuthenticatorUser(t *testing.T) {
	e := newMagicEnvWith(t, func(c *auth.Config) { c.MagicLink.AllowPasswordAccounts = true })
	email := strings.ToLower(uniqueEmail())
	userID := e.createAccount(t, email, true, true).UserID
	confirmTOTP(t, e.a, userID)

	_, path := e.issue(t, email, e.org.Slug, "")
	if rec := e.verify(path); rec.Code != http.StatusSeeOther {
		t.Fatalf("verify = %d body=%s", rec.Code, rec.Body.String())
	}
	if n := e.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND NOT mfa_pending AND NOT revoked`, userID); n != 0 {
		t.Fatalf("magic link created %d full session(s) for a user with an authenticator", n)
	}
	if n := e.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND mfa_pending`, userID); n != 1 {
		t.Fatalf("magic link created %d MFA-pending sessions, want 1", n)
	}
}

func TestMagicLinkFailsClosedWhenFactorsCannotBeRead(t *testing.T) {
	e := newMagicEnvWith(t, func(c *auth.Config) { c.MagicLink.AllowPasswordAccounts = true })
	email := strings.ToLower(uniqueEmail())
	userID := e.createAccount(t, email, true, true).UserID
	confirmTOTP(t, e.a, userID)
	execSQL(t, `UPDATE factors SET created_at = 'infinity' WHERE user_id = $1`, userID)

	_, path := e.issue(t, email, e.org.Slug, "")
	rec := e.verify(path)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("verify = %d Location=%q, want 500", rec.Code, rec.Header().Get("Location"))
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session" && c.Value != "" {
			t.Fatal("magic link set a session cookie when factors could not be read")
		}
	}
	if n := e.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND NOT revoked`, userID); n != 0 {
		t.Fatalf("magic link left %d live session(s) when factors could not be read", n)
	}
}

func confirmTOTP(t *testing.T, a *auth.Auth, userID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	enroll, err := a.EnrollTOTP(ctx, userID, "Authenticator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfirmTOTP(ctx, userID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, query string, args ...any) int {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
