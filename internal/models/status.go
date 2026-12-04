package models

// Status values describe the credential, not an individual finding.
const (
	StatusUnknown       = "unknown"
	StatusLive          = "live"
	StatusRotated       = "rotated"
	StatusRevoked       = "revoked"
	StatusFalsePositive = "false_positive"
)

// ValidStatus reports whether status is one of the supported lifecycle values.
func ValidStatus(status string) bool {
	switch status {
	case StatusUnknown, StatusLive, StatusRotated, StatusRevoked, StatusFalsePositive:
		return true
	default:
		return false
	}
}
