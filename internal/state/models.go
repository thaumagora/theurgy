package state

import "time"

const TimestampFormat = time.RFC3339

// FormatTime provides a centralized formatter to prevent time format drift across the application
func FormatTime(t time.Time) string {
	return t.Format(TimestampFormat)
}

type HostPatchState struct {
	HostID          string                        `json:"host_id"`
	Vulnerabilities map[string]VulnerabilityState `json:"vulnerabilities"`
}

type VulnerabilityState struct {
	State           string `json:"state"`
	FirstDetectedAt string `json:"first_detected_at,omitempty"`
	RemediatedAt    string `json:"remediated_at,omitempty"`
	VerifiedAt      string                 `json:"verified_at,omitempty"`
	RolledBackAt    string                 `json:"rolled_back_at,omitempty"`
	LastCheckedAt   string                 `json:"last_checked_at,omitempty"`
	RollbackData    map[string]interface{} `json:"rollback_data,omitempty"`
}

func (v *VulnerabilityState) SetFirstDetectedAt(t time.Time) {
	v.FirstDetectedAt = FormatTime(t)
}

func (v *VulnerabilityState) SetRemediatedAt(t time.Time) {
	v.RemediatedAt = FormatTime(t)
}

func (v *VulnerabilityState) SetVerifiedAt(t time.Time) {
	v.VerifiedAt = FormatTime(t)
}

func (v *VulnerabilityState) SetRolledBackAt(t time.Time) {
	v.RolledBackAt = FormatTime(t)
}

func (v *VulnerabilityState) SetLastCheckedAt(t time.Time) {
	v.LastCheckedAt = FormatTime(t)
}
