package models

// Status values for a secret. Status is about the credential itself,
// not about any single sighting of it.
const (
	StatusUnknown       = "unknown"
	StatusLive          = "live"
	StatusRotated       = "rotated"
	StatusRevoked       = "revoked"
	StatusFalsePositive = "false_positive"
)

func ValidStatus(status string) bool {
	switch status {
	case StatusUnknown, StatusLive, StatusRotated, StatusRevoked, StatusFalsePositive:
		return true
	default:
		return false
	}
}
