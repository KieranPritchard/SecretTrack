package models

// Status values describe the credential, not an individual finding.
const (
	StatusUnknown           = "unknown"
	StatusLive              = "live"
	StatusSuspectedInactive = "suspected_inactive" // Unavailable is suspected, not confirmed rotated.
	StatusRotated           = "rotated"
	StatusRevoked           = "revoked"
	StatusFalsePositive     = "false_positive"
)

// ValidStatus reports whether status is one of the supported lifecycle values.
func ValidStatus(status string) bool {
	switch status {
	case StatusUnknown, StatusLive, StatusSuspectedInactive, StatusRotated, StatusRevoked, StatusFalsePositive:
		return true
	default:
		return false
	}
}
