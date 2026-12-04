package models

// Hint returns a redacted preview that is safe to store. Short secrets
// get no preview at all, since first4+last4 of a short value is too much.
func Hint(secret string) string {
	r := []rune(secret)
	if len(r) < 16 {
		return "[redacted]"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}