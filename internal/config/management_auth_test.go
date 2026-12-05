package config

import (
	"strings"
	"testing"
)

func TestValidateManagementCredentials(t *testing.T) {
	if _, err := ValidateManagementUsername("   "); err == nil {
		t.Fatal("expected error for empty username")
	}
	if _, err := ValidateManagementUsername("bad user"); err == nil {
		t.Fatal("expected error for username with whitespace")
	}
	if _, err := ValidateManagementUsername(strings.Repeat("a", MaxManagementUsernameLength+1)); err == nil {
		t.Fatal("expected error for overly long username")
	}
	got, err := ValidateManagementUsername("  admin_01  ")
	if err != nil || got != "admin_01" {
		t.Fatalf("ValidateManagementUsername = (%q, %v), want (admin_01, nil)", got, err)
	}

	if err := ValidateManagementPassword("12345"); err == nil {
		t.Fatal("expected error for short password")
	}
	if err := ValidateManagementPassword(strings.Repeat("x", MaxManagementPasswordBytes+1)); err == nil {
		t.Fatal("expected error for overly long password")
	}
	if err := ValidateManagementPassword("123456"); err != nil {
		t.Fatalf("unexpected password validation error: %v", err)
	}
}

func TestManagementNormalizeAuthAndMigration(t *testing.T) {
	t.Run("uninitialized empty config", func(t *testing.T) {
		var m ManagementConfig
		migrated, legacyUser, err := m.NormalizeAuth()
		if err != nil || migrated || legacyUser || m.HasCredentials() {
			t.Fatalf("unexpected empty auth result: migrated=%v legacy=%v err=%v has=%v", migrated, legacyUser, err, m.HasCredentials())
		}
	})

	t.Run("legacy password only migrates to default admin", func(t *testing.T) {
		m := ManagementConfig{Password: "oldpw"}
		migrated, legacyUser, err := m.NormalizeAuth()
		if err != nil || !migrated || !legacyUser {
			t.Fatalf("unexpected legacy migration result: migrated=%v legacy=%v err=%v", migrated, legacyUser, err)
		}
		if m.Username != DefaultManagementUsername || m.Password != "" || m.PasswordHash == "" {
			t.Fatalf("unexpected migrated config: %+v", m)
		}
		if !VerifyManagementPassword(m.PasswordHash, "oldpw") {
			t.Fatal("expected migrated hash to verify legacy password")
		}
	})

	t.Run("plaintext password overrides existing hash for manual reset", func(t *testing.T) {
		oldHash, err := HashManagementPassword("oldsecret")
		if err != nil {
			t.Fatal(err)
		}
		m := ManagementConfig{
			Username:     "ops",
			Password:     "newsecret",
			PasswordHash: oldHash,
		}
		migrated, legacyUser, err := m.NormalizeAuth()
		if err != nil || !migrated || legacyUser {
			t.Fatalf("unexpected reset result: migrated=%v legacy=%v err=%v", migrated, legacyUser, err)
		}
		if m.Password != "" || !VerifyManagementPassword(m.PasswordHash, "newsecret") || VerifyManagementPassword(m.PasswordHash, "oldsecret") {
			t.Fatalf("manual reset did not replace password hash properly")
		}
	})

	t.Run("invalid hash rejected", func(t *testing.T) {
		m := ManagementConfig{Username: "admin", PasswordHash: "not-a-bcrypt-hash"}
		if _, _, err := m.NormalizeAuth(); err == nil {
			t.Fatal("expected invalid password_hash error")
		}
	})
}

func TestBackupYAMLStripsManagementCredentials(t *testing.T) {
	hash, err := HashManagementPassword("secret123")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode: "multi-port",
		Management: ManagementConfig{
			Listen:       "127.0.0.1:9091",
			Username:     "admin",
			Password:     "plainpass",
			PasswordHash: hash,
		},
	}
	data, err := cfg.BackupYAML()
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, secret := range []string{"plainpass", hash, "username: admin"} {
		if strings.Contains(text, secret) {
			t.Fatalf("BackupYAML leaked credential marker %q:\n%s", secret, text)
		}
	}
	decoded, err := DecodeBackupYAML([]byte("mode: multi-port\nmanagement:\n  listen: 127.0.0.1:9091\n  username: leaked\n  password: old\n  password_hash: "+hash+"\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Management.Username != "" || decoded.Management.Password != "" || decoded.Management.PasswordHash != "" {
		t.Fatalf("DecodeBackupYAML retained credentials: %+v", decoded.Management)
	}
}
