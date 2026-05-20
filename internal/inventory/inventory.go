package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"theurgy/internal/hosts"
)

// GenerateTemporary writes a temporary inventory file for a given host
func GenerateTemporary(projectDir string, host hosts.Host) (string, error) {
	inventoryDir := filepath.Join(projectDir, ".theurgy", "inventory")
	if err := os.MkdirAll(inventoryDir, 0755); err != nil {
		return "", err
	}

	invFile := filepath.Join(inventoryDir, fmt.Sprintf("%s.ini", host.HostID))

	line := fmt.Sprintf("%s ansible_host=%s", host.HostID, host.Address)
	if host.Access.AnsibleUser != "" {
		line += fmt.Sprintf(" ansible_user=%s", host.Access.AnsibleUser)
	}
	if host.Access.BecomeMethod != "" {
		line += fmt.Sprintf(" ansible_become=true ansible_become_method=%s", host.Access.BecomeMethod)
	}

	content := fmt.Sprintf("[targets]\n%s\n", line)

	if err := os.WriteFile(invFile, []byte(content), 0644); err != nil {
		return "", err
	}

	return filepath.Abs(invFile)
}
