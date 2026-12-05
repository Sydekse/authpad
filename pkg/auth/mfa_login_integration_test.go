package auth_test

import (
	"context"
	"fmt"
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
	if err := a.ConfirmTOTP(ctx, userID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if !login.MFARequired {
		t.Fatal("login after confirming TOTP must require MFA")
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, wrongCode(currentCode(t, enroll.Secret))); err == nil {
		t.Fatal("wrong code completed MFA")
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, currentCode(t, enroll.Secret)); err != nil {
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
	if err := a.ConfirmTOTP(ctx, created.UserID, enroll.FactorID, currentCode(t, enroll.Secret)); err != nil {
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
