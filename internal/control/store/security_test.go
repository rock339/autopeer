package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/totp"
	"dn42-autopeer/internal/control/store"
)

func TestEmailVerificationLifecycle(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), clock)

	user := mustUser(t, db, store.NewUser{
		Username: "alice",
		Email:    "alice@example.net",
		Password: "alicesecret1",
	})

	token, err := db.IssueEmailVerification(ctx, user.ID, user.Email, time.Hour)
	if err != nil || token == "" {
		t.Fatalf("IssueEmailVerification = %q, %v", token, err)
	}
	issued, ok, err := db.LastEmailVerificationAt(ctx, user.ID)
	if err != nil || !ok || !issued.Equal(clock.now()) {
		t.Fatalf("LastEmailVerificationAt = %v, %v, %v", issued, ok, err)
	}

	userID, email, consumed, err := db.ConsumeEmailVerification(ctx, token)
	if err != nil || !consumed || userID != user.ID || email != user.Email {
		t.Fatalf("Consume = %q, %q, %v, %v", userID, email, consumed, err)
	}
	if _, _, again, _ := db.ConsumeEmailVerification(ctx, token); again {
		t.Fatal("verification token reused")
	}

	marked, err := db.MarkEmailVerified(ctx, userID, email)
	if err != nil || !marked {
		t.Fatalf("MarkEmailVerified = %v, %v", marked, err)
	}
	verified, _, err := db.User(ctx, user.ID)
	if err != nil || !verified.EmailVerified() {
		t.Fatalf("user not verified: %+v, %v", verified, err)
	}

	// A new address starts unverified and drops pending links.
	if _, err := db.UpdateUser(ctx, user.ID, store.UserPatch{Email: ptr("new@example.net")}); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	changed, _, err := db.User(ctx, user.ID)
	if err != nil || changed.EmailVerified() {
		t.Fatalf("email change kept verification: %+v, %v", changed, err)
	}
	if _, ok, _ := db.LastEmailVerificationAt(ctx, user.ID); ok {
		t.Fatal("pending verification survived an email change")
	}

	expiring, err := db.IssueEmailVerification(ctx, user.ID, changed.Email, time.Minute)
	if err != nil {
		t.Fatalf("issue expiring: %v", err)
	}
	clock.advance(2 * time.Minute)
	if _, _, ok, _ := db.ConsumeEmailVerification(ctx, expiring); ok {
		t.Fatal("expired verification accepted")
	}
}

func TestTOTPStateAndRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	user := mustUser(t, db, store.NewUser{Username: "bob", Password: "bobsecret12"})

	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	if err := db.SetTOTPSecret(ctx, user.ID, secret); err != nil {
		t.Fatalf("SetTOTPSecret: %v", err)
	}
	pending, _, err := db.User(ctx, user.ID)
	if err != nil || pending.TOTPSecret != secret || pending.TOTPEnabled() {
		t.Fatalf("pending state = %+v, %v", pending, err)
	}
	if err := db.EnableTOTP(ctx, user.ID); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	enabled, _, err := db.User(ctx, user.ID)
	if err != nil || !enabled.TOTPEnabled() {
		t.Fatalf("enabled state = %+v, %v", enabled, err)
	}

	if consumed, err := db.ConsumeTOTPStep(ctx, user.ID, 100); err != nil || !consumed {
		t.Fatalf("first step = %v, %v", consumed, err)
	}
	if consumed, _ := db.ConsumeTOTPStep(ctx, user.ID, 100); consumed {
		t.Fatal("replayed TOTP step accepted")
	}
	if consumed, _ := db.ConsumeTOTPStep(ctx, user.ID, 99); consumed {
		t.Fatal("older TOTP step accepted")
	}

	codes := []string{"aaaaa-bbbbb", "ccccc-ddddd"}
	if err := db.ReplaceRecoveryCodes(ctx, user.ID, codes); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	remaining, total, err := db.RecoveryCodeCounts(ctx, user.ID)
	if err != nil || remaining != 2 || total != 2 {
		t.Fatalf("counts = %d/%d, %v", remaining, total, err)
	}
	if used, err := db.ConsumeRecoveryCode(ctx, user.ID, "AAAAA BBBBB"); err != nil || !used {
		t.Fatalf("consume recovery = %v, %v", used, err)
	}
	if used, _ := db.ConsumeRecoveryCode(ctx, user.ID, "aaaaa-bbbbb"); used {
		t.Fatal("recovery code reused")
	}
	if used, _ := db.ConsumeRecoveryCode(ctx, user.ID, "wrong-code"); used {
		t.Fatal("unknown recovery code accepted")
	}

	if err := db.DisableTOTP(ctx, user.ID); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	disabled, _, err := db.User(ctx, user.ID)
	if err != nil || disabled.TOTPSecret != "" || disabled.TOTPEnabled() {
		t.Fatalf("disabled state = %+v, %v", disabled, err)
	}
	if remaining, total, _ := db.RecoveryCodeCounts(ctx, user.ID); remaining != 0 || total != 0 {
		t.Fatalf("recovery codes survived disable: %d/%d", remaining, total)
	}
}

func TestLoginChallenges(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), clock)
	user := mustUser(t, db, store.NewUser{Username: "carol", Password: "carolsecret1"})

	token, err := db.CreateLoginChallenge(ctx, user.ID, "totp", time.Minute)
	if err != nil || token == "" {
		t.Fatalf("CreateLoginChallenge = %q, %v", token, err)
	}
	if userID, ok, err := db.ConsumeLoginChallenge(ctx, token, "totp"); err != nil || !ok || userID != user.ID {
		t.Fatalf("Consume = %q, %v, %v", userID, ok, err)
	}
	if _, ok, _ := db.ConsumeLoginChallenge(ctx, token, "totp"); ok {
		t.Fatal("challenge reused")
	}

	expiring, _ := db.CreateLoginChallenge(ctx, user.ID, "totp", time.Minute)
	clock.advance(2 * time.Minute)
	if _, ok, _ := db.ConsumeLoginChallenge(ctx, expiring, "totp"); ok {
		t.Fatal("expired challenge accepted")
	}
	if _, ok, _ := db.ConsumeLoginChallenge(ctx, expiring, "other"); ok {
		t.Fatal("challenge purpose ignored")
	}
}

func TestDeleteUserCleansCredentials(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	user := mustUser(t, db, store.NewUser{Username: "dave", Password: "davesecret12"})

	token, _, err := db.CreateUserSession(ctx, user.ID, store.SessionOptions{TTL: time.Hour})
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if _, _, err := db.CreateAPIToken(ctx, user.ID, "ci", 0); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if err := db.ReplaceRecoveryCodes(ctx, user.ID, []string{"aaaaa-bbbbb"}); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}

	if err := db.DeleteUser(ctx, user.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, _, ok, _ := db.AuthenticateSession(ctx, token); ok {
		t.Fatal("session survived user deletion")
	}
	if sessions, _ := db.SessionsByUser(ctx, user.ID); len(sessions) != 0 {
		t.Fatalf("sessions remain: %+v", sessions)
	}
	if tokens, _ := db.APITokens(ctx, user.ID); len(tokens) != 0 {
		t.Fatalf("tokens remain: %+v", tokens)
	}
	if err := db.DeleteUser(ctx, user.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete err = %v", err)
	}
}
