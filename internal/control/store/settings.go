package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

// Settings are runtime-editable, instance-wide options. Values are stored in
// the settings table so an operator can change them without a restart.
type Settings struct {
	SiteName             string `json:"site_name"`
	PublicDomain         string `json:"public_domain"`
	RegistrationOpen     bool   `json:"registration_open"`
	RequireVerifiedEmail bool   `json:"require_verified_email"`
	SessionTTLHours      int    `json:"session_ttl_hours"`
	Announcement         string `json:"announcement"`
}

// DefaultSettings is used for keys that were never written.
func DefaultSettings() Settings {
	return Settings{
		SiteName:         "dn42 Autopeer",
		RegistrationOpen: true,
		SessionTTLHours:  12,
	}
}

const (
	settingSiteName             = "site.name"
	settingPublicDomain         = "public.domain"
	settingRegistrationOpen     = "registration.open"
	settingRequireVerifiedEmail = "email.require_verified"
	settingSessionTTLHours      = "session.ttl_hours"
	settingAnnouncement         = "site.announcement"
)

// Settings loads the effective settings, falling back to defaults per key.
func (s *DB) Settings(ctx context.Context) (Settings, error) {
	settings := DefaultSettings()

	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return Settings{}, fmt.Errorf("store: load settings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return Settings{}, fmt.Errorf("store: scan setting: %w", err)
		}
		switch key {
		case settingSiteName:
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				settings.SiteName = trimmed
			}
		case settingPublicDomain:
			settings.PublicDomain = strings.TrimSpace(value)
		case settingRegistrationOpen:
			settings.RegistrationOpen = value == "true"
		case settingRequireVerifiedEmail:
			settings.RequireVerifiedEmail = value == "true"
		case settingSessionTTLHours:
			if hours, convErr := strconv.Atoi(value); convErr == nil && hours > 0 {
				settings.SessionTTLHours = hours
			}
		case settingAnnouncement:
			settings.Announcement = value
		}
	}
	return settings, rows.Err()
}

// SaveSettings validates and stores every setting.
func (s *DB) SaveSettings(_ context.Context, settings Settings) error {
	if err := ValidateSettings(settings); err != nil {
		return err
	}
	values := map[string]string{
		settingSiteName:             settings.SiteName,
		settingPublicDomain:         settings.PublicDomain,
		settingRegistrationOpen:     strconv.FormatBool(settings.RegistrationOpen),
		settingRequireVerifiedEmail: strconv.FormatBool(settings.RequireVerifiedEmail),
		settingSessionTTLHours:      strconv.Itoa(settings.SessionTTLHours),
		settingAnnouncement:         settings.Announcement,
	}

	now := s.nowMS()
	return s.withTx(func(tx *sql.Tx) error {
		for key, value := range values {
			if _, err := tx.Exec(`INSERT INTO settings (key, value, updated_at_ms) VALUES (?, ?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms`,
				key, value, now); err != nil {
				return fmt.Errorf("store: save setting %s: %w", key, err)
			}
		}
		return nil
	})
}

// ValidateSettings checks the editable fields.
func ValidateSettings(settings Settings) error {
	name := strings.TrimSpace(settings.SiteName)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("%w: site name must be 1-64 characters", ErrInvalidUserInput)
	}
	domain := strings.TrimSpace(settings.PublicDomain)
	if domain != "" {
		if len(domain) > 253 || strings.ContainsAny(domain, " \t\r\n/\"") || !strings.Contains(domain, ".") {
			return fmt.Errorf("%w: public domain is not a valid host name", ErrInvalidUserInput)
		}
	}
	if settings.SessionTTLHours < 1 || settings.SessionTTLHours > 720 {
		return fmt.Errorf("%w: session lifetime must be between 1 and 720 hours", ErrInvalidUserInput)
	}
	if len(settings.Announcement) > 2000 {
		return fmt.Errorf("%w: announcement must be at most 2000 characters", ErrInvalidUserInput)
	}
	return nil
}
