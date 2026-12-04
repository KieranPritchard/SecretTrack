package models

// Event kinds recorded in the append-only events table.
const (
	EventDetected      = "detected"
	EventRotated       = "rotated"
	EventStatusChanged = "status_changed"
)

type StatusChangeEvent struct {
	From string `json:"from"`
	To   string `json:"to"`
	By   string `json:"by"`
	Note string `json:"note,omitempty"`
}
