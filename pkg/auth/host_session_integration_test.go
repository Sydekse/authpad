package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

func importedUser(t *testing.T, a *auth.Auth, email string) uuid.UUID {
	t.Helper()
	hash := "$2a$10$7EqJtq98hPqEX7fNZaFWoOa5rMZ1CyTqYqzrk3RK1yDxJ0kq7l4lK"
	id, err := a.ImportAccount(context.Background(), auth.ImportAccountRequest{Email: email, PasswordHash: hash, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func identityVia(t *testing.T, a *auth.Auth, token string, bearer bool) *auth.Identity {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if bearer {
		r.Header.Set("Authorization", "Bearer "+token)
	} else {
		r.AddCookie(&http.Cookie{Name: "session", Value: token})
	}
	id, err := a.IdentityFromRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func auditCount(t *testing.T, userID uuid.UUID, action string) int {
	t.Helper()
	return countRows(t, `SELECT count(*) FROM auth_audit_logs WHERE user_id = $1 AND action = $2`, userID, action)
}

func TestIssueSessionResolvesAndLockEndsIt(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	userID := importedUser(t, a, uniqueEmail())

	res, err := a.IssueSession(ctx, userID, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	if res.Token == "" || res.UserID != userID || res.MFARequired || res.ExpiresAt.IsZero() {
		t.Fatalf("unexpected result %+v", res)
	}
	for _, bearer := range []bool{true, false} {
		id := identityVia(t, a, res.Token, bearer)
		if id == nil || id.UserID != userID || id.SessionID != res.SessionID || id.MFAPending {
			t.Fatalf("bearer=%v identity = %+v", bearer, id)
		}
	}
	if n := auditCount(t, userID, "session.issued"); n != 1 {
		t.Fatalf("session.issued audit rows = %d, want 1", n)
	}

	if err := a.LockAccount(ctx, userID); err != nil {
		t.Fatal(err)
	}
	for _, bearer := range []bool{true, false} {
		if id := identityVia(t, a, res.Token, bearer); id != nil {
			t.Fatalf("bearer=%v session survived the lock: %+v", bearer, id)
		}
	}
}

func TestIssueSessionRefusesLockedInactiveAndUnknownUsers(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()

	locked := importedUser(t, a, uniqueEmail())
	if err := a.LockAccount(ctx, locked); err != nil {
		t.Fatal(err)
	}
	if _, err := a.IssueSession(ctx, locked, "127.0.0.1", "test"); !errors.Is(err, auth.ErrAccountLocked) {
		t.Fatalf("locked user: err = %v, want ErrAccountLocked", err)
	}
	if err := a.UnlockAccount(ctx, locked); err != nil {
		t.Fatal(err)
	}
	if _, err := a.IssueSession(ctx, locked, "127.0.0.1", "test"); err != nil {
		t.Fatalf("unlocked user: %v", err)
	}

	for _, status := range []string{"suspended", "pending_deletion"} {
		u := importedUser(t, a, uniqueEmail())
		if err := a.SetUserStatus(ctx, u, status); err != nil {
			t.Fatal(err)
		}
		if _, err := a.IssueSession(ctx, u, "127.0.0.1", "test"); !errors.Is(err, auth.ErrAccountInactive) {
			t.Fatalf("%s user: err = %v, want ErrAccountInactive", status, err)
		}
	}

	deleted := importedUser(t, a, uniqueEmail())
	execSQL(t, `UPDATE users_auth SET status = 'deleted', deleted_at = NOW() WHERE id = $1`, deleted)
	if _, err := a.IssueSession(ctx, deleted, "127.0.0.1", "test"); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("deleted user: err = %v, want ErrUserNotFound", err)
	}

	missing := uuid.New()
	if _, err := a.IssueSession(ctx, missing, "127.0.0.1", "test"); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("unknown user: err = %v, want ErrUserNotFound", err)
	}
	if n := countRows(t, `SELECT count(*) FROM sessions WHERE user_id = $1`, missing); n != 0 {
		t.Fatalf("sessions for unknown user = %d", n)
	}
}

func TestSetAccountEmailChangesLoginAddress(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	oldEmail := strings.ToLower(uniqueEmail())
	newEmail := strings.ToLower(uniqueEmail())
	res, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: oldEmail, Password: "password1", Profile: map[string]any{"name": "Mover"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}

	if err := a.SetAccountEmail(ctx, res.UserID, "  "+newEmail+" ", true); err != nil {
		t.Fatal(err)
	}
	acct, err := a.AccountByID(ctx, res.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if acct.Email != newEmail || !acct.EmailVerified {
		t.Fatalf("account = %+v, want email %q verified", acct, newEmail)
	}
	if _, err := a.Login(ctx, newEmail, "password1", "127.0.0.1", "test"); err != nil {
		t.Fatalf("login with new address: %v", err)
	}
	if _, err := a.Login(ctx, oldEmail, "password1", "127.0.0.1", "test"); err == nil {
		t.Fatal("login with the old address still works")
	}
	if n := auditCount(t, res.UserID, "email.changed"); n != 1 {
		t.Fatalf("email.changed audit rows = %d, want 1", n)
	}

	if err := a.SetAccountEmail(ctx, res.UserID, newEmail, false); err != nil {
		t.Fatalf("setting the same address again: %v", err)
	}
	if acct, _ := a.AccountByID(ctx, res.UserID); acct.EmailVerified {
		t.Fatal("verified flag was not cleared")
	}
}

func TestSetAccountEmailRefusesDuplicateInvalidAndUnknown(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	taken := strings.ToLower(uniqueEmail())
	importedUser(t, a, taken)
	mine := importedUser(t, a, strings.ToLower(uniqueEmail()))
	before, _ := a.AccountByID(ctx, mine)

	if err := a.SetAccountEmail(ctx, mine, taken, true); !errors.Is(err, auth.ErrEmailTaken) {
		t.Fatalf("duplicate: err = %v, want ErrEmailTaken", err)
	}
	for _, bad := range []string{"", "   ", "not-an-email", "Name <a@example.com>"} {
		if err := a.SetAccountEmail(ctx, mine, bad, true); !errors.Is(err, auth.ErrInvalidEmail) {
			t.Fatalf("%q: err = %v, want ErrInvalidEmail", bad, err)
		}
	}
	if err := a.SetAccountEmail(ctx, uuid.New(), strings.ToLower(uniqueEmail()), true); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("unknown user: err = %v, want ErrUserNotFound", err)
	}
	after, _ := a.AccountByID(ctx, mine)
	if after.Email != before.Email {
		t.Fatalf("email changed to %q after refused updates", after.Email)
	}
	if n := auditCount(t, mine, "email.changed"); n != 0 {
		t.Fatalf("audit rows for refused changes = %d", n)
	}
}

func TestSetAccountEmailMapsUniqueViolationFromConcurrentWriter(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	mine := importedUser(t, a, strings.ToLower(uniqueEmail()))
	before, _ := a.AccountByID(ctx, mine)
	target := strings.ToLower(uniqueEmail())
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	fn, trg := "rival_claims_email_"+suffix, "rival_claims_email_trg_"+suffix
	execSQL(t, `CREATE FUNCTION `+fn+`() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.email = '`+target+`' THEN
    INSERT INTO users_auth (email) VALUES (NEW.email);
  END IF;
  RETURN NEW;
END $$`)
	execSQL(t, `CREATE TRIGGER `+trg+` BEFORE UPDATE OF email ON users_auth FOR EACH ROW EXECUTE FUNCTION `+fn+`()`)
	t.Cleanup(func() {
		execSQL(t, `DROP TRIGGER `+trg+` ON users_auth`)
		execSQL(t, `DROP FUNCTION `+fn+`()`)
	})

	if err := a.SetAccountEmail(ctx, mine, target, true); !errors.Is(err, auth.ErrEmailTaken) {
		t.Fatalf("err = %v, want ErrEmailTaken", err)
	}
	after, _ := a.AccountByID(ctx, mine)
	if after.Email != before.Email {
		t.Fatalf("email changed to %q after the refused update", after.Email)
	}
	if n := auditCount(t, mine, "email.changed"); n != 0 {
		t.Fatalf("audit rows for the refused change = %d", n)
	}
}

func TestIssueSessionForTOTPUserIsMFAPendingUntilCompleteMFA(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Roles = []auth.RoleDefinition{{Name: "admin"}}
	})
	ctx := context.Background()
	h := mounted(a)
	_, userID, enroll := confirmedTOTPUser(t, a)
	if err := a.AssignRole(ctx, userID, "admin"); err != nil {
		t.Fatal(err)
	}

	res, err := a.IssueSession(ctx, userID, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	if !res.MFARequired {
		t.Fatalf("result = %+v, want MFARequired", res)
	}
	cookies := []*http.Cookie{{Name: "session", Value: res.Token}}
	if rec := send(h, http.MethodGet, "/api/v1/admin/roles", "", cookies); rec.Code != http.StatusForbidden {
		t.Fatalf("admin route with the pending session = %d, want 403", rec.Code)
	}
	if id := identityVia(t, a, res.Token, true); id == nil || !id.MFAPending {
		t.Fatalf("identity = %+v, want MFAPending", id)
	}
	if a.ValidBearerToken(httptest.NewRequest(http.MethodGet, "/", nil), res.Token) {
		t.Fatal("pending session passed ValidBearerToken")
	}

	if err := a.CompleteMFA(ctx, res.SessionID, userID, "000000"); err == nil {
		t.Fatal("a wrong code completed MFA")
	}
	if rec := send(h, http.MethodGet, "/api/v1/admin/roles", "", cookies); rec.Code != http.StatusForbidden {
		t.Fatalf("admin route after a wrong code = %d, want 403", rec.Code)
	}
	if err := a.CompleteMFA(ctx, res.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatal(err)
	}
	if rec := send(h, http.MethodGet, "/api/v1/admin/roles", "", cookies); rec.Code != http.StatusOK {
		t.Fatalf("admin route after CompleteMFA = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if id := identityVia(t, a, res.Token, true); id == nil || id.MFAPending {
		t.Fatalf("identity after CompleteMFA = %+v, want full", id)
	}
	if !a.ValidBearerToken(httptest.NewRequest(http.MethodGet, "/", nil), res.Token) {
		t.Fatal("completed session failed ValidBearerToken")
	}
}
