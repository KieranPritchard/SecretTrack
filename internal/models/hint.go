package models

// Hint returns the first and last four runes for secrets of at least 16 runes.
// Shorter secrets are fully redacted.
func Hint(secret string) string {
	r := []rune(secret)
	if len(r) < 16 {
		return "[redacted]"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}
