package inventory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"theurgy/internal/hosts"
)

// GenerateTemporary writes a temporary INI inventory file for the given hosts.
// It also writes Ansible host_vars into a host_vars directory if any are provided.
func GenerateTemporary(projectDir string, targetHosts []hosts.Host, passwords map[string]string, hostVars map[string]map[string]interface{}) (string, error) {
	inventoryDir := filepath.Join(projectDir, ".theurgy", "inventory")
	
	// Clean up previous host_vars to prevent state bleeding between runs
	hostVarsDir := filepath.Join(inventoryDir, "host_vars")
	os.RemoveAll(hostVarsDir)
	
	if err := os.MkdirAll(inventoryDir, 0755); err != nil {
		return "", err
	}

	invFile := filepath.Join(inventoryDir, "targets.ini")

	content := "[targets]\n"
	for _, host := range targetHosts {
		line := fmt.Sprintf("%s ansible_host=%s", host.HostID, host.Address)
		if host.Access.AnsibleUser != "" {
			line += fmt.Sprintf(" ansible_user=%s", host.Access.AnsibleUser)
		}
		if host.Access.BecomeMethod != "" {
			line += fmt.Sprintf(" ansible_become=true ansible_become_method=%s", host.Access.BecomeMethod)
		}
		if host.Access.Port != "" {
			line += fmt.Sprintf(" ansible_port=%s", host.Access.Port)
		}
		if host.Access.SSHKeyPath != "" {
			escapedKeyPath := strings.ReplaceAll(host.Access.SSHKeyPath, "'", "\\'")
			line += fmt.Sprintf(" ansible_ssh_private_key_file='%s'", escapedKeyPath)
		}
		if pass, ok := passwords[host.HostID]; ok && pass != "" {
			escaped := strings.ReplaceAll(pass, "'", "\\'")
			line += fmt.Sprintf(" ansible_become_pass='%s'", escaped)
		}
		content += line + "\n"
	}

	if err := os.WriteFile(invFile, []byte(content), 0644); err != nil {
		return "", err
	}

	if len(hostVars) > 0 {
		if err := os.MkdirAll(hostVarsDir, 0755); err != nil {
			return "", err
		}
		for hostID, vars := range hostVars {
			data, err := json.MarshalIndent(vars, "", "  ")
			if err != nil {
				return "", err
			}
			varFile := filepath.Join(hostVarsDir, fmt.Sprintf("%s.json", hostID))
			if err := os.WriteFile(varFile, data, 0644); err != nil {
				return "", err
			}
		}
	}

	return filepath.Abs(invFile)
}
