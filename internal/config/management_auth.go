package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const (
	DefaultManagementUsername   = "admin"
	MinManagementPasswordLength = 6
	MaxManagementPasswordBytes  = 72
	MaxManagementUsernameLength = 64
)

// ValidateManagementUsername trims and validates a management admin username.
func ValidateManagementUsername(username string) (string, error) {
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return "", errors.New("管理员账号不能为空")
	}
	if len([]rune(trimmed)) > MaxManagementUsernameLength {
		return "", fmt.Errorf("管理员账号长度不能超过 %d 个字符", MaxManagementUsernameLength)
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", errors.New("管理员账号不能包含空格或控制字符")
		}
	}
	return trimmed, nil
}

// ValidateManagementPassword enforces management password length bounds.
func ValidateManagementPassword(password string) error {
	if len([]rune(password)) < MinManagementPasswordLength {
		return fmt.Errorf("密码长度至少为 %d 位", MinManagementPasswordLength)
	}
	if len([]byte(password)) > MaxManagementPasswordBytes {
		return fmt.Errorf("密码长度不能超过 %d 字节", MaxManagementPasswordBytes)
	}
	return nil
}

// HashManagementPassword computes a bcrypt hash for a validated password.
func HashManagementPassword(password string) (string, error) {
	if len([]byte(password)) > MaxManagementPasswordBytes {
		return "", fmt.Errorf("密码长度不能超过 %d 字节", MaxManagementPasswordBytes)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("生成密码哈希失败: %w", err)
	}
	return string(hash), nil
}

// VerifyManagementPassword checks a plaintext password against a bcrypt hash.
func VerifyManagementPassword(hash, password string) bool {
	if strings.TrimSpace(hash) == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// HasCredentials reports whether management authentication credentials are configured.
func (m ManagementConfig) HasCredentials() bool {
	return strings.TrimSpace(m.Username) != "" && (strings.TrimSpace(m.PasswordHash) != "" || m.Password != "")
}

// NormalizeAuth migrates plaintext management.password into a bcrypt password_hash
// and applies the default "admin" username for legacy password-only configs.
// Plaintext password takes precedence over password_hash so users can reset
// credentials by editing config.yaml.
func (m *ManagementConfig) NormalizeAuth() (migrated bool, legacyDefaultUser bool, err error) {
	if m == nil {
		return false, false, nil
	}
	m.Username = strings.TrimSpace(m.Username)
	m.PasswordHash = strings.TrimSpace(m.PasswordHash)

	if m.Password != "" {
		if m.Username == "" {
			m.Username = DefaultManagementUsername
			legacyDefaultUser = true
		} else {
			validated, err := ValidateManagementUsername(m.Username)
			if err != nil {
				return false, false, fmt.Errorf("management.username: %w", err)
			}
			m.Username = validated
		}
		hash, err := HashManagementPassword(m.Password)
		if err != nil {
			return false, false, fmt.Errorf("management.password: %w", err)
		}
		m.PasswordHash = hash
		m.Password = ""
		return true, legacyDefaultUser, nil
	}

	if m.PasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(m.PasswordHash)); err != nil {
			return false, false, fmt.Errorf("management.password_hash 格式无效: %w", err)
		}
		if m.Username == "" {
			m.Username = DefaultManagementUsername
			return true, true, nil
		}
		validated, err := ValidateManagementUsername(m.Username)
		if err != nil {
			return false, false, fmt.Errorf("management.username: %w", err)
		}
		m.Username = validated
		return false, false, nil
	}

	// Both password and password_hash are empty -> uninitialized state.
	return false, false, nil
}
