package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"dn42-autopeer/internal/auth/password"
)

// Account roles and statuses.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Errors returned by the account API.
var (
	// ErrInvalidCredentials is returned for unknown users, wrong passwords and
	// disabled accounts alike, so callers cannot probe account existence.
	ErrInvalidCredentials = errors.New("store: invalid credentials")
	// ErrLastAdmin guards against removing the only usable administrator.
	ErrLastAdmin = errors.New("store: cannot remove the last active administrator")
	// ErrInvalidUserInput marks values that failed account validation.
	ErrInvalidUserInput = errors.New("store: invalid user input")
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)

// User is a portal account. PasswordHash and TOTPSecret never leave the
// process.
type User struct {
	ID                string     `json:"id"`
	Username          string     `json:"username"`
	Email             string     `json:"email,omitempty"`
	Role              string     `json:"role"`
	Status            string     `json:"status"`
	ASN               uint32     `json:"asn,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
	PasswordChangedAt *time.Time `json:"password_changed_at,omitempty"`
	EmailVerifiedAt   *time.Time `json:"email_verified_at,omitempty"`
	TOTPEnabledAt     *time.Time `json:"totp_enabled_at,omitempty"`
	PasswordHash      string     `json:"-"`
	TOTPSecret        string     `json:"-"`
	TOTPLastStep      int64      `json:"-"`
}

// HasPassword reports whether the account can sign in with a local password.
// Accounts created through Kioubit only hold an ASN.
func (u User) HasPassword() bool { return u.PasswordHash != "" }

// EmailVerified reports whether the account has confirmed its email address.
func (u User) EmailVerified() bool { return u.EmailVerifiedAt != nil }

// TOTPEnabled reports whether a second factor is required at sign-in.
func (u User) TOTPEnabled() bool { return u.TOTPEnabledAt != nil && u.TOTPSecret != "" }

// NewUser is the input for CreateUser.
type NewUser struct {
	Username string
	Email    string
	Password string
	Role     string
	ASN      uint32
}

// UserPatch carries optional account mutations; nil fields are untouched.
type UserPatch struct {
	Role   *string
	Status *string
	Email  *string
	ASN    *uint32
}

// UserFilter narrows and paginates ListUsers.
type UserFilter struct {
	Query  string
	Role   string
	Status string
	Limit  int
	Offset int
}

const userColumns = `id, username, email, password_hash, role, status, asn,
	created_at_ms, updated_at_ms, last_login_at_ms, password_changed_at_ms,
	email_verified_at_ms, totp_secret, totp_enabled_at_ms, totp_last_step`

// ValidateUsername normalises and checks a username. The normalised form is
// what gets stored and looked up.
func ValidateUsername(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePattern.MatchString(name) {
		return "", fmt.Errorf("%w: username must be 3-32 characters of a-z, 0-9, _ . - and start with a letter or digit", ErrInvalidUserInput)
	}
	return name, nil
}

// CreateUser inserts an account. A non-empty password is hashed; an empty one
// leaves the account password-less (Kioubit or administrator-managed).
func (s *DB) CreateUser(ctx context.Context, input NewUser) (User, error) {
	username, err := ValidateUsername(input.Username)
	if err != nil {
		return User{}, err
	}
	role := strings.TrimSpace(input.Role)
	if role == "" {
		role = RoleUser
	}
	if role != RoleAdmin && role != RoleUser {
		return User{}, fmt.Errorf("%w: role must be admin or user", ErrInvalidUserInput)
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if err := validateEmail(email); err != nil {
		return User{}, err
	}

	var hash string
	if input.Password != "" {
		if err := password.Validate(input.Password); err != nil {
			return User{}, fmt.Errorf("%w: %s", ErrInvalidUserInput, err)
		}
		if hash, err = password.Hash(input.Password); err != nil {
			return User{}, err
		}
	}

	now := s.nowMS()
	user := User{
		ID:           newID(),
		Username:     username,
		Email:        email,
		Role:         role,
		Status:       StatusActive,
		ASN:          input.ASN,
		PasswordHash: hash,
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO users (
			id, username, email, password_hash, role, status, asn,
			created_at_ms, updated_at_ms, last_login_at_ms, password_changed_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?,0,?)`,
		user.ID, user.Username, user.Email, user.PasswordHash, user.Role, user.Status, user.ASN,
		now, now, passwordChangedAt(hash, now),
	); err != nil {
		if isUnique(err) {
			if strings.Contains(strings.ToLower(err.Error()), "users.asn") {
				return User{}, fmt.Errorf("%w: ASN is already bound to another account", ErrConflict)
			}
			return User{}, fmt.Errorf("%w: username is already taken", ErrConflict)
		}
		return User{}, fmt.Errorf("store: create user: %w", err)
	}
	user.CreatedAt = time.UnixMilli(now).UTC()
	user.UpdatedAt = user.CreatedAt
	if hash != "" {
		user.PasswordChangedAt = &user.CreatedAt
	}
	return user, nil
}

// User loads an account by id.
func (s *DB) User(ctx context.Context, id string) (User, bool, error) {
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: load user: %w", err)
	}
	return user, true, nil
}

// UserByUsername loads an account by its normalised username.
func (s *DB) UserByUsername(ctx context.Context, username string) (User, bool, error) {
	name := strings.ToLower(strings.TrimSpace(username))
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE username = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: load user: %w", err)
	}
	return user, true, nil
}

// UserByASN loads the account bound to an ASN.
func (s *DB) UserByASN(ctx context.Context, asn uint32) (User, bool, error) {
	if asn == 0 {
		return User{}, false, nil
	}
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE asn = ?`, asn))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: load user by ASN: %w", err)
	}
	return user, true, nil
}

// UserByEmail loads the account matching a verified or pending address.
func (s *DB) UserByEmail(ctx context.Context, email string) (User, bool, error) {
	normalised := strings.ToLower(strings.TrimSpace(email))
	if normalised == "" {
		return User{}, false, nil
	}
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email = ?`, normalised))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: load user by email: %w", err)
	}
	return user, true, nil
}

// CountUsers returns the number of accounts; zero means first run.
func (s *DB) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("store: count users: %w", err)
	}
	return count, nil
}

// ListUsers returns a page of accounts plus the total matching the filter.
func (s *DB) ListUsers(ctx context.Context, filter UserFilter) ([]User, int, error) {
	limit, offset := clampPage(filter.Limit, filter.Offset)

	where := []string{"1=1"}
	args := []any{}
	if query := strings.TrimSpace(filter.Query); query != "" {
		where = append(where, `(username LIKE ? OR email LIKE ?)`)
		like := "%" + strings.ToLower(query) + "%"
		args = append(args, like, like)
	}
	if role := strings.TrimSpace(filter.Role); role != "" {
		where = append(where, `role = ?`)
		args = append(args, role)
	}
	if status := strings.TrimSpace(filter.Status); status != "" {
		where = append(where, `status = ?`)
		args = append(args, status)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count users: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users WHERE `+clause+
		` ORDER BY created_at_ms DESC, username LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list users: %w", err)
	}
	defer func() { _ = rows.Close() }()

	users := make([]User, 0, limit)
	for rows.Next() {
		user, scanErr := scanUser(rows)
		if scanErr != nil {
			return nil, 0, fmt.Errorf("store: scan user: %w", scanErr)
		}
		users = append(users, user)
	}
	return users, total, rows.Err()
}

// UpdateUser applies a patch and returns the updated account.
func (s *DB) UpdateUser(ctx context.Context, id string, patch UserPatch) (User, error) {
	var updated User
	err := s.withTx(func(tx *sql.Tx) error {
		current, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: user %s", ErrNotFound, id)
		}
		if err != nil {
			return err
		}

		role, status, email, asn := current.Role, current.Status, current.Email, current.ASN
		if patch.Role != nil {
			role = strings.TrimSpace(*patch.Role)
			if role != RoleAdmin && role != RoleUser {
				return fmt.Errorf("%w: role must be admin or user", ErrInvalidUserInput)
			}
		}
		if patch.Status != nil {
			status = strings.TrimSpace(*patch.Status)
			if status != StatusActive && status != StatusDisabled {
				return fmt.Errorf("%w: status must be active or disabled", ErrInvalidUserInput)
			}
		}
		if patch.Email != nil {
			email = strings.ToLower(strings.TrimSpace(*patch.Email))
			if err := validateEmail(email); err != nil {
				return err
			}
		}
		if patch.ASN != nil {
			asn = *patch.ASN
		}

		if current.Role == RoleAdmin && current.Status == StatusActive &&
			(role != RoleAdmin || status != StatusActive) {
			others, countErr := countOtherActiveAdmins(tx, current.ID)
			if countErr != nil {
				return countErr
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}

		now := s.nowMS()
		if _, err := tx.Exec(`UPDATE users SET role = ?, status = ?, email = ?, asn = ?, updated_at_ms = ?
			WHERE id = ?`, role, status, email, asn, now, current.ID); err != nil {
			if isUnique(err) {
				return fmt.Errorf("%w: ASN is already bound to another account", ErrConflict)
			}
			return fmt.Errorf("store: update user: %w", err)
		}
		if email != current.Email {
			// A new address is unverified again; stale links must not work.
			if _, err := tx.Exec(`UPDATE users SET email_verified_at_ms = 0 WHERE id = ?`, current.ID); err != nil {
				return fmt.Errorf("store: reset email verification: %w", err)
			}
			if _, err := tx.Exec(`DELETE FROM email_verifications WHERE user_id = ?`, current.ID); err != nil {
				return fmt.Errorf("store: drop email verifications: %w", err)
			}
			current.EmailVerifiedAt = nil
		}
		current.Role, current.Status, current.Email, current.ASN = role, status, email, asn
		current.UpdatedAt = time.UnixMilli(now).UTC()
		updated = current
		return nil
	})
	if err != nil {
		return User{}, err
	}

	if updated.Status == StatusDisabled {
		if _, err := s.RevokeAllSessions(ctx, updated.ID); err != nil {
			return User{}, err
		}
	}
	return updated, nil
}

// DeleteUser removes an account, explicitly revoking its sessions and deleting
// its API tokens before the row disappears (the foreign keys would do it too,
// but the audit expectation is an explicit cleanup).
func (s *DB) DeleteUser(_ context.Context, id string) error {
	return s.withTx(func(tx *sql.Tx) error {
		current, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: user %s", ErrNotFound, id)
		}
		if err != nil {
			return err
		}
		if current.Role == RoleAdmin && current.Status == StatusActive {
			others, countErr := countOtherActiveAdmins(tx, current.ID)
			if countErr != nil {
				return countErr
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
		for _, statement := range []string{
			`DELETE FROM api_tokens WHERE user_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`,
			`DELETE FROM recovery_codes WHERE user_id = ?`,
			`DELETE FROM email_verifications WHERE user_id = ?`,
			`DELETE FROM login_challenges WHERE user_id = ?`,
			`DELETE FROM users WHERE id = ?`,
		} {
			if _, err := tx.Exec(statement, id); err != nil {
				return fmt.Errorf("store: delete user: %w", err)
			}
		}
		return nil
	})
}

// SetPassword replaces an account password.
func (s *DB) SetPassword(ctx context.Context, id, plain string) error {
	if err := password.Validate(plain); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidUserInput, err)
	}
	hash, err := password.Hash(plain)
	if err != nil {
		return err
	}
	now := s.nowMS()
	result, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, password_changed_at_ms = ?,
		updated_at_ms = ? WHERE id = ?`, hash, now, now, id)
	if err != nil {
		return fmt.Errorf("store: set password: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set password rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: user %s", ErrNotFound, id)
	}
	return nil
}

// Authenticate checks a username/password pair and stamps the login time.
func (s *DB) Authenticate(ctx context.Context, username, plain string) (User, error) {
	user, ok, err := s.UserByUsername(ctx, username)
	if err != nil {
		return User{}, err
	}
	if !ok {
		// Keep the response time close to the wrong-password path so account
		// existence is not observable.
		_, _ = password.Hash("timing-equaliser")
		return User{}, ErrInvalidCredentials
	}
	if !user.HasPassword() || !password.Verify(user.PasswordHash, plain) {
		return User{}, ErrInvalidCredentials
	}
	if user.Status != StatusActive {
		return User{}, ErrInvalidCredentials
	}

	now := s.nowMS()
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at_ms = ? WHERE id = ?`, now, user.ID); err != nil {
		return User{}, fmt.Errorf("store: stamp login: %w", err)
	}
	stamp := time.UnixMilli(now).UTC()
	user.LastLoginAt = &stamp
	return user, nil
}

// EnsureASNUser returns the account bound to an ASN, creating a password-less
// one on first sight. Used by Kioubit and demo sign-ins.
func (s *DB) EnsureASNUser(ctx context.Context, asn uint32) (User, error) {
	if asn == 0 {
		return User{}, fmt.Errorf("%w: ASN is required", ErrInvalidUserInput)
	}
	if user, ok, err := s.UserByASN(ctx, asn); err != nil {
		return User{}, err
	} else if ok {
		return user, nil
	}

	name := fmt.Sprintf("asn-%d", asn)
	user, err := s.CreateUser(ctx, NewUser{Username: name, Role: RoleUser, ASN: asn})
	if err == nil {
		return user, nil
	}
	if !errors.Is(err, ErrConflict) {
		return User{}, err
	}
	// Lost a race with a concurrent sign-in: reuse the winner.
	if user, ok, lookupErr := s.UserByASN(ctx, asn); lookupErr == nil && ok {
		return user, nil
	}
	return User{}, err
}

func countOtherActiveAdmins(tx *sql.Tx, excludeID string) (int, error) {
	var count int
	err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?`,
		excludeID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("store: count admins: %w", err)
	}
	return count, nil
}

func scanUser(row scanner) (User, error) {
	var (
		user                           User
		createdMS, updatedMS           int64
		lastLoginMS, passwordChangedMS int64
		emailVerifiedMS, totpEnabledMS int64
	)
	if err := row.Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.Status, &user.ASN,
		&createdMS, &updatedMS, &lastLoginMS, &passwordChangedMS,
		&emailVerifiedMS, &user.TOTPSecret, &totpEnabledMS, &user.TOTPLastStep,
	); err != nil {
		return User{}, err
	}
	user.CreatedAt = time.UnixMilli(createdMS).UTC()
	user.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	if lastLoginMS > 0 {
		stamp := time.UnixMilli(lastLoginMS).UTC()
		user.LastLoginAt = &stamp
	}
	if passwordChangedMS > 0 {
		stamp := time.UnixMilli(passwordChangedMS).UTC()
		user.PasswordChangedAt = &stamp
	}
	if emailVerifiedMS > 0 {
		stamp := time.UnixMilli(emailVerifiedMS).UTC()
		user.EmailVerifiedAt = &stamp
	}
	if totpEnabledMS > 0 {
		stamp := time.UnixMilli(totpEnabledMS).UTC()
		user.TOTPEnabledAt = &stamp
	}
	return user, nil
}

func validateEmail(email string) error {
	if email == "" {
		return nil
	}
	if len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>") || strings.Count(email, "@") != 1 {
		return fmt.Errorf("%w: email address is not valid", ErrInvalidUserInput)
	}
	parts := strings.SplitN(email, "@", 2)
	if parts[0] == "" || !strings.Contains(parts[1], ".") {
		return fmt.Errorf("%w: email address is not valid", ErrInvalidUserInput)
	}
	return nil
}

func passwordChangedAt(hash string, nowMS int64) int64 {
	if hash == "" {
		return 0
	}
	return nowMS
}

func clampPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
