package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
)

const acceptPath = "/api/v1/organizations/invitations/accept"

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

func newOrg(t *testing.T, a *auth.Auth, owner uuid.UUID) *auth.Organization {
	t.Helper()
	slug := "sec-" + uuid.NewString()[:8]
	org, err := a.CreateOrganization(context.Background(), owner, "Org "+slug, slug, nil)
	if err != nil {
		t.Fatal(err)
	}
	return org
}

func invite(t *testing.T, a *auth.Auth, slug string, actor uuid.UUID, email, role string) (string, *auth.OrganizationInvitation) {
	t.Helper()
	token, inv, err := a.InviteToOrganization(context.Background(), slug, actor, email, role, nil)
	if err != nil {
		t.Fatal(err)
	}
	return token, inv
}

func tokenBody(token string) string { return fmt.Sprintf(`{"token":%q}`, token) }

func activeMembers(t *testing.T, orgID uuid.UUID) int {
	t.Helper()
	return countRows(t, `SELECT COUNT(*) FROM organization_memberships WHERE organization_id = $1 AND status = 'active'`, orgID)
}

func TestOrgAdminCannotRevokeAnotherOrgsInvitation(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	ctx := context.Background()
	ownerA, cookiesA := orgAccount(t, a, uniqueEmail(), true)
	ownerB, _ := orgAccount(t, a, uniqueEmail(), true)
	slugA, slugB := newOrg(t, a, ownerA).Slug, newOrg(t, a, ownerB).Slug

	tokenB, invB := invite(t, a, slugB, ownerB, uniqueEmail(), "member")
	if rec := send(h, http.MethodDelete, "/api/v1/organizations/"+slugA+"/invitations/"+invB.ID.String(), "", cookiesA); rec.Code != http.StatusNotFound {
		t.Errorf("owner of one organization revoking another's invitation = %d, want 404", rec.Code)
	}
	if _, _, err := a.PeekOrganizationInvite(ctx, tokenB); err != nil {
		t.Errorf("the other organization's invitation no longer works: %v", err)
	}

	_, invA := invite(t, a, slugA, ownerA, uniqueEmail(), "member")
	path := "/api/v1/organizations/" + slugA + "/invitations/" + invA.ID.String()
	if rec := send(h, http.MethodDelete, path, "", cookiesA); rec.Code != http.StatusNoContent {
		t.Fatalf("revoking an invitation of your own organization = %d, want 204", rec.Code)
	}
	if rec := send(h, http.MethodDelete, path, "", cookiesA); rec.Code != http.StatusNotFound {
		t.Errorf("revoking an invitation that is no longer pending = %d, want 404", rec.Code)
	}
}

func TestOrgInviteJoinsOnlyTheInvitedVerifiedEmail(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	ctx := context.Background()
	owner, _ := orgAccount(t, a, uniqueEmail(), true)
	org := newOrg(t, a, owner)
	email := uniqueEmail()
	token, _ := invite(t, a, org.Slug, owner, email, "admin")

	stranger, strangerCookies := orgAccount(t, a, uniqueEmail(), true)
	if rec := send(h, http.MethodPost, acceptPath, tokenBody(token), strangerCookies); rec.Code != http.StatusForbidden {
		t.Errorf("an account with another email accepting the invitation = %d, want 403", rec.Code)
	}
	if _, err := a.RequireOrgMember(ctx, org.Slug, stranger); err == nil {
		t.Error("an account with another email joined the organization")
	}

	// uniqueEmail is mixed case; the invitation stores it lower-cased.
	invitee, inviteeCookies := orgAccount(t, a, email, false)
	if rec := send(h, http.MethodPost, acceptPath, tokenBody(token), inviteeCookies); rec.Code != http.StatusForbidden {
		t.Errorf("the invited email accepting before it is verified = %d, want 403", rec.Code)
	}
	if _, err := a.RequireOrgMember(ctx, org.Slug, invitee); err == nil {
		t.Error("an unverified account joined the organization")
	}

	execSQL(t, `UPDATE users_auth SET email_verified = true WHERE id = $1`, invitee)
	if rec := send(h, http.MethodPost, acceptPath, tokenBody(token), inviteeCookies); rec.Code != http.StatusOK {
		t.Fatalf("the invited, verified email accepting = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if m, err := a.RequireOrgMember(ctx, org.Slug, invitee); err != nil || m.Role != "admin" {
		t.Fatalf("invitee membership = %+v, %v; want active admin", m, err)
	}
}

func TestOrgSignupInviteRequiresTheInvitedEmail(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	owner, _ := orgAccount(t, a, uniqueEmail(), true)
	org := newOrg(t, a, owner)
	email := uniqueEmail()
	token, _ := invite(t, a, org.Slug, owner, email, "member")
	signup := func(email string) int {
		body := fmt.Sprintf(`{"email":%q,"password":"password1","name":"New Hire","org_invite_token":%q}`, email, token)
		return send(h, http.MethodPost, "/api/v1/auth/signup", body, nil).Code
	}

	if code := signup(uniqueEmail()); code != http.StatusBadRequest {
		t.Errorf("signing up with another email and the invitation = %d, want 400", code)
	}
	if n := activeMembers(t, org.ID); n != 1 {
		t.Fatalf("organization has %d active members after a signup with another email, want 1", n)
	}
	if code := signup(email); code != http.StatusCreated {
		t.Fatalf("signing up with the invited email = %d, want 201", code)
	}
	if n := activeMembers(t, org.ID); n != 2 {
		t.Errorf("organization has %d active members after the invitee signed up, want 2", n)
	}
}

func TestOrgInviteDoesNotChangeAnExistingMembersRole(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	ctx := context.Background()
	ownerEmail := uniqueEmail()
	owner, ownerCookies := orgAccount(t, a, ownerEmail, true)
	org := newOrg(t, a, owner)
	memberEmail := uniqueEmail()
	member, memberCookies := orgAccount(t, a, memberEmail, true)
	if _, err := a.AddOrganizationMember(ctx, org.ID, member, "member"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, email, role, want string
		user                    uuid.UUID
		cookies                 []*http.Cookie
	}{
		{"member invited as admin", memberEmail, "admin", "member", member, memberCookies},
		{"last owner invited as member", ownerEmail, "member", "owner", owner, ownerCookies},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, _ := invite(t, a, org.Slug, owner, tc.email, tc.role)
			if rec := send(h, http.MethodPost, acceptPath, tokenBody(token), tc.cookies); rec.Code != http.StatusConflict {
				t.Errorf("an active member accepting an invitation = %d, want 409", rec.Code)
			}
			if m, err := a.RequireOrgMember(ctx, org.Slug, tc.user); err != nil || m.Role != tc.want {
				t.Errorf("membership = %+v, %v; want role %q", m, err, tc.want)
			}
		})
	}
}

// An invitation revoked while it is being accepted must not leave a membership
// behind: a membership exists exactly when the invitation was accepted.
func TestOrgInviteRevokedWhileAcceptingLeavesNoMembership(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	owner, ownerCookies := orgAccount(t, a, uniqueEmail(), true)
	email := uniqueEmail()
	invitee, inviteeCookies := orgAccount(t, a, email, true)
	for round := 0; round < 25; round++ {
		org := newOrg(t, a, owner)
		token, inv := invite(t, a, org.Slug, owner, email, "member")
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			send(h, http.MethodPost, acceptPath, tokenBody(token), inviteeCookies)
		}()
		go func() {
			defer wg.Done()
			<-start
			send(h, http.MethodDelete, "/api/v1/organizations/"+org.Slug+"/invitations/"+inv.ID.String(), "", ownerCookies)
		}()
		close(start)
		wg.Wait()
		member := countRows(t, `SELECT COUNT(*) FROM organization_memberships WHERE organization_id = $1 AND user_id = $2 AND status = 'active'`, org.ID, invitee)
		accepted := countRows(t, `SELECT COUNT(*) FROM organization_invitations WHERE id = $1 AND accepted_at IS NOT NULL`, inv.ID)
		if member != accepted {
			t.Errorf("round %d: %d active membership(s) but invitation accepted = %d", round, member, accepted)
		}
	}
}

func TestOrgInviteAcceptsKeepMembershipLimitUnderConcurrency(t *testing.T) {
	a, _ := newOrgSecurityEnv(t, func(c *auth.Config) { c.Tenancy.MaxMembershipsPerUser = 1 })
	ctx := context.Background()
	email := uniqueEmail()
	user, _ := orgAccount(t, a, email, true)
	tokens := make([]string, 20)
	for i := range tokens {
		slug := "lim-" + uuid.NewString()[:8]
		if _, err := a.EnsureOrganization(ctx, slug, slug, uuid.Nil); err != nil {
			t.Fatal(err)
		}
		token, _, err := a.PlatformInvite(ctx, slug, email, "member", nil)
		if err != nil {
			t.Fatal(err)
		}
		tokens[i] = token
	}
	errs := make([]error, len(tokens))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, token := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = a.AcceptOrganizationInvite(ctx, token, user)
		}()
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !errors.Is(err, auth.ErrMembershipLimit) {
			t.Errorf("accept failed with %v, want %v", err, auth.ErrMembershipLimit)
		}
	}
	n := countRows(t, `SELECT COUNT(*) FROM organization_memberships WHERE user_id = $1 AND status = 'active'`, user)
	if ok != 1 || n != 1 {
		t.Errorf("%d concurrent accepts with MaxMembershipsPerUser = 1: %d succeeded, %d active memberships; want 1 and 1", len(tokens), ok, n)
	}
}

func switchOrg(t *testing.T, h http.Handler, slug string, cookies []*http.Cookie) {
	t.Helper()
	if rec := send(h, http.MethodPost, "/api/v1/session/organization", fmt.Sprintf(`{"slug":%q}`, slug), cookies); rec.Code != http.StatusNoContent {
		t.Fatalf("switching active organization = %d %s", rec.Code, rec.Body.String())
	}
}

// orgClaims returns the organization and org_role a GET endpoint reports.
func orgClaims(t *testing.T, h http.Handler, path string, cookies []*http.Cookie) (org any, role any, body map[string]any) {
	t.Helper()
	rec := send(h, http.MethodGet, path, "", cookies)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body["organization"], body["org_role"], body
}

var orgClaimPaths = []string{"/api/v1/auth/session", "/api/v1/idp/userinfo", "/api/v1/account"}

func TestRemovedMemberSessionsLoseTheOrganization(t *testing.T) {
	a, h := newOrgSecurityEnv(t, nil)
	ctx := context.Background()
	owner, ownerCookies := orgAccount(t, a, uniqueEmail(), true)
	org := newOrg(t, a, owner)
	member, memberCookies := orgAccount(t, a, uniqueEmail(), true)
	if _, err := a.AddOrganizationMember(ctx, org.ID, member, "admin"); err != nil {
		t.Fatal(err)
	}
	switchOrg(t, h, org.Slug, memberCookies)
	if _, role, _ := orgClaims(t, h, "/api/v1/auth/session", memberCookies); role != "admin" {
		t.Fatalf("org_role before removal = %v, want admin", role)
	}

	if rec := send(h, http.MethodDelete, "/api/v1/organizations/"+org.Slug+"/members/"+member.String(), "", ownerCookies); rec.Code != http.StatusNoContent {
		t.Fatalf("removing member = %d %s", rec.Code, rec.Body.String())
	}
	if n := countRows(t, `SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND active_organization_id IS NOT NULL`, member); n != 0 {
		t.Errorf("%d session(s) of the removed member still have the organization active", n)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(memberCookies[0])
	id, err := a.IdentityFromRequest(req)
	if err != nil || id == nil {
		t.Fatalf("identity of the removed member: %v", err)
	}
	if id.ActiveOrganizationID != nil {
		t.Errorf("identity of the removed member still has active organization %s", id.ActiveOrganizationID)
	}
	for _, path := range orgClaimPaths {
		if org, role, _ := orgClaims(t, h, path, memberCookies); org != nil || role != nil {
			t.Errorf("GET %s after removal: organization = %v, org_role = %v; want neither", path, org, role)
		}
	}
}

// A session can still point at an organization whose membership ended, for
// example one removed before sessions were cleared on removal.
func TestEndedMembershipGivesNoOrganizationClaims(t *testing.T) {
	a, h := newOrgSecurityEnv(t, func(c *auth.Config) { c.Tenancy.OrgPrivateMetadataKeys = []string{"salary"} })
	ctx := context.Background()
	owner, _ := orgAccount(t, a, uniqueEmail(), true)
	org := newOrg(t, a, owner)
	member, memberCookies := orgAccount(t, a, uniqueEmail(), true)
	if _, err := a.AddOrganizationMember(ctx, org.ID, member, "admin"); err != nil {
		t.Fatal(err)
	}
	execSQL(t, `UPDATE users_profile SET metadata = '{"salary": 100}' WHERE user_id = $1`, member)
	switchOrg(t, h, org.Slug, memberCookies)
	salary := func() any {
		_, _, body := orgClaims(t, h, "/api/v1/account", memberCookies)
		md, _ := body["metadata"].(map[string]any)
		return md["salary"]
	}
	if salary() == nil {
		t.Fatal("org-private metadata missing while the membership is active")
	}
	execSQL(t, `UPDATE organization_memberships SET status = 'removed' WHERE organization_id = $1 AND user_id = $2`, org.ID, member)

	for _, path := range orgClaimPaths {
		if org, role, _ := orgClaims(t, h, path, memberCookies); org != nil || role != nil {
			t.Errorf("GET %s with an ended membership: organization = %v, org_role = %v; want neither", path, org, role)
		}
	}
	if salary() != nil {
		t.Error("GET /api/v1/account with an ended membership returned org-private metadata")
	}
}

func TestReAddingRemovedMemberCountsAgainstMembershipLimit(t *testing.T) {
	a, _ := newOrgSecurityEnv(t, func(c *auth.Config) { c.Tenancy.MaxMembershipsPerUser = 1 })
	ctx := context.Background()
	owner, _ := orgAccount(t, a, uniqueEmail(), true)
	org := newOrg(t, a, owner)
	user, _ := orgAccount(t, a, uniqueEmail(), true)
	if _, err := a.AddOrganizationMember(ctx, org.ID, user, "member"); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveOrgMember(ctx, org.Slug, owner, user); err != nil {
		t.Fatal(err)
	}
	other, err := a.EnsureOrganization(ctx, "lim-"+uuid.NewString()[:8], "Other", uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddOrganizationMember(ctx, other.ID, user, "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddOrganizationMember(ctx, org.ID, user, "member"); !errors.Is(err, auth.ErrMembershipLimit) {
		t.Errorf("re-adding a removed member past MaxMembershipsPerUser = %v, want %v", err, auth.ErrMembershipLimit)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM organization_memberships WHERE user_id = $1 AND status = 'active'`, user); n != 1 {
		t.Errorf("user has %d active memberships, want 1", n)
	}
}
