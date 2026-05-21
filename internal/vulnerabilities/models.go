package vulnerabilities

import "time"

type Vulnerability struct {
	VulnerabilityID    string             `json:"vulnerability_id"`
	Title              string             `json:"title"`
	Status             string             `json:"status"`
	Severity           string             `json:"severity"`
	CVEs               []string           `json:"cves"`
	AffectedPlatforms  []string           `json:"affected_platforms"`
	References         []Reference        `json:"references"`
	MitigationStrategy MitigationStrategy `json:"mitigation_strategy"`
	Tags               []string           `json:"tags"`
	CreatedAt          time.Time          `json:"created_at"`
}

type Reference struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type MitigationStrategy struct {
	Summary           string `json:"summary"`
	RequiresReboot    bool   `json:"requires_reboot"`
	RollbackAvailable bool   `json:"rollback_available"`
}
