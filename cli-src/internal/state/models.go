package state

import "time"

type HostPatchState struct {
	HostID          string                        `json:"host_id"`
	Vulnerabilities map[string]VulnerabilityState `json:"vulnerabilities"`
}

type VulnerabilityState struct {
	State           string     `json:"state"`
	FirstDetectedAt time.Time  `json:"first_detected_at"`
	PatchedAt       *time.Time `json:"patched_at,omitempty"`
	VerifiedAt      *time.Time `json:"verified_at,omitempty"`
	LastCheckedAt   time.Time  `json:"last_checked_at"`
}
