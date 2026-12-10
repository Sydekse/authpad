package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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

func TestTOTPSecretIsEncryptedAtRest(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)

	stored := storedTOTPSecret(t, enroll.FactorID)
	if strings.Contains(stored, enroll.Secret) {
		t.Fatalf("factors.secret_enc holds the TOTP secret in plaintext: %q", stored)
	}
	if !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("factors.secret_enc = %q, want a v1: ciphertext", stored)
	}

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatalf("encrypted factor rejected a valid code: %v", err)
	}
}

func TestTOTPSecretNeedsTheSessionSecretItWasSealedWith(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)

	other, _ := testAuthWith(t, func(c *auth.Config) {
		c.Security.SessionSecret = "a-different-session-secret-32-chars!"
	})
	login, err := other.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err == nil {
		t.Fatal("a server with another SessionSecret read the TOTP secret")
	}
}

func TestLegacyPlaintextTOTPSecretStillWorksAndIsSealedOnUse(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)
	execSQL(t, `UPDATE factors SET secret_enc = $1 WHERE id = $2`, enroll.Secret, enroll.FactorID)

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatalf("legacy plaintext factor rejected a valid code: %v", err)
	}
	if stored := storedTOTPSecret(t, enroll.FactorID); !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("legacy plaintext secret was not sealed after use: %q", stored)
	}
}

func TestTOTPEnrollRefusedWithoutSessionSecret(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) { c.Security.SessionSecret = "" })
	ctx := context.Background()
	created, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "No Key"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnrollTOTP(ctx, created.UserID, "Authenticator"); err == nil {
		t.Fatal("TOTP enrollment stored a secret without an encryption key")
	}
	if n := countRows(t, `SELECT count(*) FROM factors WHERE user_id = $1`, created.UserID); n != 0 {
		t.Fatalf("enrollment without a key left %d factor row(s)", n)
	}
}

func storedTOTPSecret(t *testing.T, factorID uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var s string
	if err := conn.QueryRow(ctx, `SELECT secret_enc FROM factors WHERE id = $1`, factorID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// nextCode is the code for the next 30-second step. It is still inside the
// validation window, and unlike the current code it was not used to confirm
// the factor.
func nextCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestMFAChallengeRejectsUnconfirmedFactor(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	second := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/enroll", `{"label":"Second"}`, withSession(u.token)), http.StatusOK)
	factorID, secret := second["factor_id"].(string), second["secret"].(string)

	pending := loginPendingMFA(t, h, u.email)
	if rec := mfaChallenge(h, pending, factorID, currentCode(t, secret)); rec.Code == http.StatusOK {
		t.Error("a code from an unconfirmed authenticator completed the MFA challenge")
	}
	if n := countRows(t, `SELECT count(*) FROM factors WHERE id = $1 AND verified`, factorID); n != 0 {
		t.Error("the MFA challenge confirmed an unconfirmed authenticator")
	}
}

func TestMFACodeCannotBeReplayed(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)

	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", u.confirmCode); rec.Code == http.StatusOK {
		t.Error("the code that confirmed the authenticator also completed a login")
	}
	code := nextCode(t, u.secret)
	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", code); rec.Code != http.StatusOK {
		t.Fatalf("first use of a fresh code: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", code); rec.Code == http.StatusOK {
		t.Error("a TOTP code completed a second login")
	}
}

func TestMFAVerifyIsRateLimited(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Security.RateLimitRPM = 1
		c.Security.RateLimitBurst = 3
	})
	h := mounted(a)
	created, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "Rate"}}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	enroll := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, withSession(created.Token)), http.StatusOK)
	bad := fmt.Sprintf(`{"factor_id":%q,"code":%q}`, enroll["factor_id"], wrongCode(currentCode(t, enroll["secret"].(string))))
	for i := 0; i < 10; i++ {
		if rec := send(h, http.MethodPost, "/api/v1/auth/mfa/verify", bad, withSession(created.Token)); rec.Code == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("ten wrong codes in a row on /auth/mfa/verify were never rate limited")
}

func TestMFAChallengeRevokesSessionAfterFiveWrongCodes(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	pending := loginPendingMFA(t, h, u.email)
	bad := wrongCode(nextCode(t, u.secret))
	for i := 0; i < 5; i++ {
		if rec := mfaChallenge(h, pending, "", bad); rec.Code == http.StatusOK {
			t.Fatal("a wrong code completed the MFA challenge")
		}
	}
	if rec := mfaChallenge(h, pending, "", nextCode(t, u.secret)); rec.Code == http.StatusOK {
		t.Fatal("a sixth attempt completed the MFA challenge after five wrong codes")
	}
	if n := countRows(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND mfa_pending AND NOT revoked`, u.userID); n != 0 {
		t.Fatalf("%d MFA-pending session(s) still live after five wrong codes", n)
	}
}

func TestCompleteMFARevokesSessionAfterFiveWrongCodes(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	ctx := context.Background()
	login, err := a.Login(ctx, u.email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	bad := wrongCode(nextCode(t, u.secret))
	for i := 0; i < 5; i++ {
		if err := a.CompleteMFA(ctx, login.SessionID, u.userID, bad); err == nil {
			t.Fatal("a wrong code completed MFA")
		}
	}
	if err := a.CompleteMFA(ctx, login.SessionID, u.userID, nextCode(t, u.secret)); err == nil {
		t.Fatal("a sixth attempt completed MFA after five wrong codes")
	}
	if n := countRows(t, `SELECT count(*) FROM sessions WHERE id = $1 AND NOT revoked`, login.SessionID); n != 0 {
		t.Fatal("the MFA-pending session is still live after five wrong codes")
	}
}

func TestRecoveryCodesAreIssuedOnlyWhenTheAuthenticatorIsConfirmed(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	created, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "Codes"}}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	enroll := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, withSession(created.Token)), http.StatusOK)
	if codes := stringsOf(enroll["recovery_codes"]); len(codes) != 0 {
		t.Errorf("enroll handed out %d recovery codes before the authenticator was confirmed", len(codes))
	}
	if n := countRows(t, `SELECT count(*) FROM mfa_recovery_codes WHERE user_id = $1`, created.UserID); n != 0 {
		t.Errorf("enroll stored %d recovery codes before the authenticator was confirmed", n)
	}
	body := fmt.Sprintf(`{"factor_id":%q,"code":%q}`, enroll["factor_id"], currentCode(t, enroll["secret"].(string)))
	verify := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/verify", body, withSession(created.Token)), http.StatusOK)
	if codes := stringsOf(verify["recovery_codes"]); len(codes) != 8 {
		t.Errorf("confirming the authenticator returned %d recovery codes, want 8", len(codes))
	}
}

func TestRecoveryCodesHave80BitsAndKeyedHashes(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	if len(u.recovery) == 0 {
		t.Fatal("no recovery codes were issued")
	}
	for _, code := range u.recovery {
		// base32 carries 5 bits per character.
		if len(code)*5 < 80 {
			t.Errorf("recovery code %q has %d bits, want at least 80", code, len(code)*5)
		}
		sum := sha256.Sum256([]byte(code))
		if n := countRows(t, `SELECT count(*) FROM mfa_recovery_codes WHERE user_id = $1 AND code_hash = $2`, u.userID, base64.URLEncoding.EncodeToString(sum[:])); n != 0 {
			t.Errorf("recovery code %q is stored as an unkeyed SHA-256", code)
		}
	}
	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", u.recovery[0]); rec.Code != http.StatusOK {
		t.Fatalf("recovery code rejected: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRecoveryCodeFromBeforeKeyedHashesStillWorksOnce(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	sum := sha256.Sum256([]byte("LEGACY42"))
	execSQL(t, `INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)`, u.userID, base64.URLEncoding.EncodeToString(sum[:]))

	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", "legacy42"); rec.Code != http.StatusOK {
		t.Fatalf("legacy recovery code rejected: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", "LEGACY42"); rec.Code == http.StatusOK {
		t.Fatal("a legacy recovery code worked twice")
	}
}

func TestAbandonedEnrollmentKeepsRecoveryCodes(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	if len(u.recovery) == 0 {
		t.Fatal("no recovery codes were issued")
	}
	if rec := send(h, http.MethodPost, "/api/v1/auth/mfa/enroll", `{"label":"Abandoned"}`, withSession(u.token)); rec.Code != http.StatusOK {
		t.Fatalf("second enroll: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := mfaChallenge(h, loginPendingMFA(t, h, u.email), "", u.recovery[0]); rec.Code != http.StatusOK {
		t.Fatalf("starting a second enrollment invalidated the existing recovery codes: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMFAChallengeRotatesSessionToken(t *testing.T) {
	a, _ := testAuth(t)
	h := mounted(a)
	u := newMFAHTTPUser(t, a, h)
	pending := loginPendingMFA(t, h, u.email)

	rec := mfaChallenge(h, pending, "", nextCode(t, u.secret))
	body := decodeJSON(t, rec, http.StatusOK)
	rotated := cookieValue(rec, "session")
	if rotated == "" || rotated == pending {
		t.Fatalf("completing the MFA challenge kept the pre-MFA session token (cookie=%q)", rotated)
	}
	if body["token"] != rotated {
		t.Errorf("challenge returned token %q, want the rotated cookie value", body["token"])
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/mfa", "", withSession(pending)); rec.Code != http.StatusUnauthorized {
		t.Errorf("pre-MFA token after the challenge: status=%d, want 401", rec.Code)
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/mfa", "", withSession(rotated)); rec.Code != http.StatusOK {
		t.Errorf("rotated token: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

// mfaHTTPUser has one TOTP factor, enrolled and confirmed over HTTP.
type mfaHTTPUser struct {
	email       string
	userID      uuid.UUID
	token       string // full session from signup
	secret      string
	confirmCode string
	recovery    []string
}

func newMFAHTTPUser(t *testing.T, a *auth.Auth, h http.Handler) *mfaHTTPUser {
	t.Helper()
	email := fmt.Sprintf("mfa-%s@example.com", uuid.NewString())
	created, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{Email: email, Password: "password1", Profile: map[string]any{"name": "MFA User"}}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	u := &mfaHTTPUser{email: email, userID: created.UserID, token: created.Token}
	enroll := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/enroll", `{"label":"Authenticator"}`, withSession(u.token)), http.StatusOK)
	u.secret = enroll["secret"].(string)
	u.confirmCode = currentCode(t, u.secret)
	body := fmt.Sprintf(`{"factor_id":%q,"code":%q}`, enroll["factor_id"], u.confirmCode)
	verify := decodeJSON(t, send(h, http.MethodPost, "/api/v1/auth/mfa/verify", body, withSession(u.token)), http.StatusOK)
	if u.recovery = stringsOf(verify["recovery_codes"]); len(u.recovery) == 0 {
		u.recovery = stringsOf(enroll["recovery_codes"])
	}
	return u
}

func loginPendingMFA(t *testing.T, h http.Handler, email string) string {
	t.Helper()
	rec := send(h, http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"password1"}`, email), nil)
	if body := decodeJSON(t, rec, http.StatusOK); body["mfa_required"] != true {
		t.Fatalf("login did not ask for MFA: %v", body)
	}
	return cookieValue(rec, "session")
}

func mfaChallenge(h http.Handler, token, factorID, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"factor_id": factorID, "code": code})
	return send(h, http.MethodPost, "/api/v1/auth/mfa/challenge", string(body), withSession(token))
}

func withSession(token string) []*http.Cookie {
	return []*http.Cookie{{Name: "session", Value: token}}
}

func cookieValue(rec *httptest.ResponseRecorder, name string) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder, want int) map[string]any {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status=%d body=%s, want %d", rec.Code, rec.Body.String(), want)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return out
}

func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s, ok := s.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
