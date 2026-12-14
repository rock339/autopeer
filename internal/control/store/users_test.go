package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/store"
)

func mustUser(t *testing.T, db *store.DB, input store.NewUser) store.User {
	t.Helper()
	user, err := db.CreateUser(context.Background(), input)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", input.Username, err)
	}
	return user
}

func TestUserLifecycle(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())

	admin := mustUser(t, db, store.NewUser{
		Username: "Root",
		Email:    "root@example.net",
		Password: "adminsecret1",
		Role:     store.RoleAdmin,
	})
	if admin.Username != "root" {
		t.Fatalf("username not normalised: %q", admin.Username)
	}
	if !admin.HasPassword() || admin.PasswordHash == "" {
		t.Fatal("admin password hash missing")
	}
	if admin.Status != store.StatusActive || admin.Role != store.RoleAdmin {
		t.Fatalf("admin defaults = %+v", admin)
	}

	if _, err := db.CreateUser(ctx, store.NewUser{Username: "root", Password: "adminsecret1"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate username err = %v", err)
	}
	if _, err := db.CreateUser(ctx, store.NewUser{Username: "weak", Password: "short"}); !errors.Is(err, store.ErrInvalidUserInput) {
		t.Fatalf("weak password err = %v", err)
	}
	if _, err := db.CreateUser(ctx, store.NewUser{Username: "bad name!", Password: "longenough1"}); !errors.Is(err, store.ErrInvalidUserInput) {
		t.Fatalf("bad username err = %v", err)
	}
	if _, err := db.CreateUser(ctx, store.NewUser{Username: "mail", Email: "nope", Password: "longenough1"}); !errors.Is(err, store.ErrInvalidUserInput) {
		t.Fatalf("bad email err = %v", err)
	}

	if _, err := db.Authenticate(ctx, "root", "wrong-password"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("wrong password err = %v", err)
	}
	authenticated, err := db.Authenticate(ctx, "ROOT", "adminsecret1")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if authenticated.LastLoginAt == nil {
		t.Fatal("last_login_at not stamped")
	}

	bob := mustUser(t, db, store.NewUser{
		Username: "bob",
		Password: "bobsecret12",
		ASN:      4242420090,
	})
	if _, err := db.CreateUser(ctx, store.NewUser{Username: "carol", Password: "carolsecret1", ASN: 4242420090}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate ASN err = %v", err)
	}

	if err := db.SetPassword(ctx, bob.ID, "bobsecret99"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if _, err := db.Authenticate(ctx, "bob", "bobsecret99"); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
	if _, err := db.Authenticate(ctx, "bob", "bobsecret12"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}

	if _, err := db.UpdateUser(ctx, bob.ID, store.UserPatch{Status: ptr(store.StatusDisabled)}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := db.Authenticate(ctx, "bob", "bobsecret99"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("disabled account can sign in: %v", err)
	}
	if _, err := db.UpdateUser(ctx, bob.ID, store.UserPatch{Status: ptr(store.StatusActive)}); err != nil {
		t.Fatalf("enable: %v", err)
	}

	users, total, err := db.ListUsers(ctx, store.UserFilter{Query: "bo", Limit: 1})
	if err != nil || total != 1 || len(users) != 1 || users[0].Username != "bob" {
		t.Fatalf("ListUsers = %+v, %d, %v", users, total, err)
	}
	if count, err := db.CountUsers(ctx); err != nil || count != 2 {
		t.Fatalf("CountUsers = %d, %v", count, err)
	}

	if _, err := db.UpdateUser(ctx, admin.ID, store.UserPatch{Role: ptr(store.RoleUser)}); !errors.Is(err, store.ErrLastAdmin) {
		t.Fatalf("demote last admin err = %v", err)
	}
	if err := db.DeleteUser(ctx, admin.ID); !errors.Is(err, store.ErrLastAdmin) {
		t.Fatalf("delete last admin err = %v", err)
	}
	if err := db.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatalf("delete bob: %v", err)
	}
	if _, ok, err := db.UserByUsername(ctx, "bob"); err != nil || ok {
		t.Fatalf("deleted user still present: %v, %v", ok, err)
	}
}

func TestAccountSessions(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), clock)
	user := mustUser(t, db, store.NewUser{Username: "alice", Password: "alicesecret1"})

	token, session, err := db.CreateUserSession(ctx, user.ID, store.SessionOptions{
		TTL:       time.Hour,
		IP:        "127.0.0.1",
		UserAgent: "httptest",
	})
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if token == "" || session.ID == "" {
		t.Fatal("empty session token or id")
	}

	gotSession, gotUser, ok, err := db.AuthenticateSession(ctx, token)
	if err != nil || !ok || gotSession.ID != session.ID || gotUser.ID != user.ID {
		t.Fatalf("AuthenticateSession = %+v, %+v, %v, %v", gotSession, gotUser, ok, err)
	}
	if gotSession.IP != "127.0.0.1" {
		t.Fatalf("session ip = %q", gotSession.IP)
	}
	if _, _, ok, _ := db.AuthenticateSession(ctx, "bogus"); ok {
		t.Fatal("bogus token accepted")
	}

	second, secondSession, err := db.CreateUserSession(ctx, user.ID, store.SessionOptions{TTL: time.Hour})
	if err != nil {
		t.Fatalf("second session: %v", err)
	}
	sessions, err := db.SessionsByUser(ctx, user.ID)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("SessionsByUser = %d, %v", len(sessions), err)
	}

	if _, err := db.RevokeOtherSessions(ctx, user.ID, session.ID); err != nil {
		t.Fatalf("RevokeOtherSessions: %v", err)
	}
	if _, _, ok, _ := db.AuthenticateSession(ctx, second); ok {
		t.Fatal("revoked session still works")
	}
	if revoked, err := db.RevokeSession(ctx, user.ID, secondSession.ID); err != nil || revoked {
		t.Fatalf("revoking already-revoked session = %v, %v", revoked, err)
	}
	if revoked, err := db.RevokeSession(ctx, "someone-else", session.ID); err != nil || revoked {
		t.Fatalf("cross-user revoke = %v, %v", revoked, err)
	}

	clock.advance(2 * time.Hour)
	if _, _, ok, _ := db.AuthenticateSession(ctx, token); ok {
		t.Fatal("expired session still valid")
	}
	if sessions, _ := db.SessionsByUser(ctx, user.ID); len(sessions) != 0 {
		t.Fatalf("expired session listed: %+v", sessions)
	}

	// The ASN-bound compatibility helpers provision an account on first use.
	legacyToken, err := db.CreateSession(4242420099, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if asn, ok, err := db.Session(legacyToken); err != nil || !ok || asn != 4242420099 {
		t.Fatalf("Session = %d, %v, %v", asn, ok, err)
	}
	if err := db.DeleteSession(legacyToken); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, ok, _ := db.Session(legacyToken); ok {
		t.Fatal("deleted session still valid")
	}
}

func TestAPITokens(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), clock)
	user := mustUser(t, db, store.NewUser{Username: "alice", Password: "alicesecret1"})

	token, plaintext, err := db.CreateAPIToken(ctx, user.ID, "ci", 0)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if plaintext == "" || token.Prefix == "" {
		t.Fatalf("token = %+v plaintext=%q", token, plaintext)
	}
	owner, ok, err := db.AuthenticateAPIToken(ctx, plaintext)
	if err != nil || !ok || owner.ID != user.ID {
		t.Fatalf("AuthenticateAPIToken = %+v, %v, %v", owner, ok, err)
	}
	if _, ok, _ := db.AuthenticateAPIToken(ctx, "dn42_nope"); ok {
		t.Fatal("unknown token accepted")
	}

	tokens, err := db.APITokens(ctx, user.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ID != token.ID {
		t.Fatalf("APITokens = %+v, %v", tokens, err)
	}

	expiring, expiringPlain, err := db.CreateAPIToken(ctx, user.ID, "short", time.Minute)
	if err != nil {
		t.Fatalf("expiring token: %v", err)
	}
	clock.advance(2 * time.Minute)
	if _, ok, _ := db.AuthenticateAPIToken(ctx, expiringPlain); ok {
		t.Fatal("expired token accepted")
	}

	if deleted, err := db.DeleteAPIToken(ctx, user.ID, expiring.ID); err != nil || !deleted {
		t.Fatalf("DeleteAPIToken = %v, %v", deleted, err)
	}
	if deleted, _ := db.DeleteAPIToken(ctx, "other", token.ID); deleted {
		t.Fatal("cross-user token delete")
	}
}

func TestSettingsAndAudit(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())

	defaults, err := db.Settings(ctx)
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	if defaults.SiteName == "" || !defaults.RegistrationOpen || defaults.SessionTTLHours != 12 {
		t.Fatalf("defaults = %+v", defaults)
	}

	wanted := store.Settings{
		SiteName:         "沐白 Peering",
		PublicDomain:     "peer.example.net",
		RegistrationOpen: false,
		SessionTTLHours:  48,
		Announcement:     "维护窗口周日",
	}
	if err := db.SaveSettings(ctx, wanted); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	saved, err := db.Settings(ctx)
	if err != nil || saved != wanted {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
	if err := db.SaveSettings(ctx, store.Settings{SiteName: "x", SessionTTLHours: 0}); !errors.Is(err, store.ErrInvalidUserInput) {
		t.Fatalf("invalid settings err = %v", err)
	}

	for _, action := range []string{store.AuditLoginSucceeded, store.AuditUserCreated, store.AuditSettingsUpdated} {
		if err := db.AppendAudit(ctx, store.AuditEntry{
			ActorLabel: "root",
			Action:     action,
			Detail:     "detail",
		}); err != nil {
			t.Fatalf("AppendAudit(%s): %v", action, err)
		}
	}
	entries, total, err := db.AuditLog(ctx, store.AuditFilter{Limit: 2})
	if err != nil || total != 3 || len(entries) != 2 {
		t.Fatalf("AuditLog = %d, %d, %v", len(entries), total, err)
	}
	filtered, total, err := db.AuditLog(ctx, store.AuditFilter{Action: store.AuditUserCreated})
	if err != nil || total != 1 || filtered[0].Action != store.AuditUserCreated {
		t.Fatalf("filtered audit = %+v, %d, %v", filtered, total, err)
	}
	byActor, total, err := db.AuditLog(ctx, store.AuditFilter{Actor: "roo"})
	if err != nil || total != 3 || len(byActor) != 3 {
		t.Fatalf("actor filter = %d, %v", total, err)
	}
}

func TestIdempotencyStore(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), clock)

	record := store.IdempotencyRecord{
		Key:         "user-1:abc",
		Method:      "POST",
		Path:        "/api/v1/peers",
		RequestHash: "hash-1",
		Status:      201,
		ContentType: "application/json",
		Body:        []byte(`{"ok":true}`),
	}
	if err := db.SaveIdempotency(ctx, record, time.Hour); err != nil {
		t.Fatalf("SaveIdempotency: %v", err)
	}
	stored, found, err := db.LookupIdempotency(ctx, record.Key)
	if err != nil || !found || string(stored.Body) != string(record.Body) || stored.Status != 201 {
		t.Fatalf("LookupIdempotency = %+v, %v, %v", stored, found, err)
	}

	clock.advance(2 * time.Hour)
	if _, found, _ := db.LookupIdempotency(ctx, record.Key); found {
		t.Fatal("expired idempotency record returned")
	}
}

func TestStats(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	mustUser(t, db, store.NewUser{Username: "root", Password: "adminsecret1", Role: store.RoleAdmin})
	stats, err := db.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Users != 1 || stats.DisabledUsers != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func ptr[T any](value T) *T { return &value }
