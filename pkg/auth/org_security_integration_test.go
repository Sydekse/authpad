package auth_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

func newOrgSecurityEnv(t *testing.T, tweak func(*auth.Config)) (*auth.Auth, http.Handler) {
	t.Helper()
	a, _ := testAuthWith(t, func(c *auth.Config) {
		c.Tenancy.Enabled = true
		c.Tenancy.AllowCreateOrganization = true
		if tweak != nil {
			tweak(c)
		}
	})
	return a, mounted(a)
}

// orgAccount creates an account with a session and returns its id and cookies.
func orgAccount(t *testing.T, a *auth.Auth, email string, verified bool) (uuid.UUID, []*http.Cookie) {
	t.Helper()
	res, err := a.CreateAccount(context.Background(), auth.CreateAccountRequest{
		Email: email, Password: "password1", Profile: map[string]any{"name": "Org User"}, EmailVerified: verified,
	}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return res.UserID, []*http.Cookie{{Name: "session", Value: res.Token}}
}

func newOrg(t *testing.T, a *auth.Auth, owner uuid.UUID) string {
	t.Helper()
	slug := "sec-" + uuid.NewString()[:8]
	if _, err := a.CreateOrganization(context.Background(), owner, "Org "+slug, slug, nil); err != nil {
		t.Fatal(err)
	}
	return slug
}

func TestOrgAdminCannotRevokeAnotherOrgsInvitation(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	ctx := context.Background()
	ownerA, cookiesA := orgAccount(t, a, uniqueEmail(), true)
	ownerB, _ := orgAccount(t, a, uniqueEmail(), true)
	slugA, slugB := newOrg(t, a, ownerA), newOrg(t, a, ownerB)

	tokenB, invB, err := a.InviteToOrganization(ctx, slugB, ownerB, uniqueEmail(), "member", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := send(h, http.MethodDelete, "/api/v1/organizations/"+slugA+"/invitations/"+invB.ID.String(), "", cookiesA); rec.Code != http.StatusNotFound {
		t.Errorf("owner of one organization revoking another's invitation = %d, want 404", rec.Code)
	}
	if _, _, err := a.PeekOrganizationInvite(ctx, tokenB); err != nil {
		t.Errorf("the other organization's invitation no longer works: %v", err)
	}

	_, invA, err := a.InviteToOrganization(ctx, slugA, ownerA, uniqueEmail(), "member", nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + slugA + "/invitations/" + invA.ID.String()
	if rec := send(h, http.MethodDelete, path, "", cookiesA); rec.Code != http.StatusNoContent {
		t.Fatalf("revoking an invitation of your own organization = %d, want 204", rec.Code)
	}
	if rec := send(h, http.MethodDelete, path, "", cookiesA); rec.Code != http.StatusNotFound {
		t.Errorf("revoking an invitation that is no longer pending = %d, want 404", rec.Code)
	}
}
