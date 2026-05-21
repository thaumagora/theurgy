package hosts

import "time"

type Host struct {
	HostID                string                `json:"host_id"`
	Hostname              string                `json:"hostname"`
	Address               string                `json:"address"`
	Platform              string                `json:"platform"`
	OSFamily              string                `json:"os_family"`
	OSVersion             string                `json:"os_version"`
	Environment           string                `json:"environment"`
	InfrastructureContext InfrastructureContext `json:"infrastructure_context"`
	Access                Access                `json:"access"`
	Tags                  []string              `json:"tags"`
	CreatedAt             time.Time             `json:"created_at"`
}

type InfrastructureContext struct {
	Type    string `json:"type"`
	Account string `json:"account"`
	Region  string `json:"region"`
}

type Access struct {
	AnsibleUser            string `json:"ansible_user"`
	Port                   string `json:"port"`
	SSHKeyPath             string `json:"ssh_key_path"`
	BecomeMethod           string `json:"become_method"`
	RequiresBecomePassword bool   `json:"requires_become_password"`
}
