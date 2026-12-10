package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
)

func TestMFAPendingSessionCannotUseAdminOrUserAccess(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Roles = []auth.RoleDefinition{{Name: "admin"}}
	})
	ctx := context.Background()
	h := mounted(a)
	email, adminID, enroll := confirmedTOTPUser(t, a)
	if err := a.AssignRole(ctx, adminID, "admin"); err != nil {
		t.Fatal(err)
	}
	other, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "Other"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}

	login := send(h, http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"password1"}`, email), nil)
	if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), `"mfa_required":true`) {
		t.Fatalf("login = %d %s, want an MFA challenge", login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()

	routes := []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/admin/roles", ""},
		{http.MethodGet, "/api/v1/admin/audit", ""},
		{http.MethodPost, "/api/v1/admin/roles/assign", fmt.Sprintf(`{"user_id":%q,"role":"admin"}`, other.UserID)},
		{http.MethodGet, "/api/v1/idp/users/" + other.UserID.String(), ""},
		{http.MethodGet, "/api/v1/idp/users/" + other.UserID.String() + "/roles", ""},
		{http.MethodGet, "/api/v1/idp/users/" + adminID.String() + "/groups", ""},
	}
	for _, r := range routes {
		if rec := send(h, r.method, r.path, r.body, cookies); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s with an MFA-pending session = %d, want 403", r.method, r.path, rec.Code)
		}
	}
	if n := countRows(t, `SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = $1 AND r.name = 'admin'`, other.UserID); n != 0 {
		t.Fatal("an MFA-pending session granted the admin role")
	}

	challenge := send(h, http.MethodPost, "/api/v1/auth/mfa/challenge", fmt.Sprintf(`{"code":%q}`, nextCode(t, enroll.Secret)), cookies)
	if challenge.Code != http.StatusOK {
		t.Fatalf("challenge = %d %s", challenge.Code, challenge.Body.String())
	}
	cookies = challenge.Result().Cookies()
	for _, r := range routes {
		if rec := send(h, r.method, r.path, r.body, cookies); rec.Code >= 300 {
			t.Errorf("%s %s after MFA = %d %s", r.method, r.path, rec.Code, rec.Body.String())
		}
	}
}
