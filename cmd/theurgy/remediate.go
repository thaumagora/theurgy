package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"theurgy/internal/ansible"
	"theurgy/internal/hosts"
	"theurgy/internal/inventory"
	"theurgy/internal/prompt"
	"theurgy/internal/state"

	"github.com/spf13/cobra"
)

var remediateHost string

var remediateCmd = &cobra.Command{
	Use:   "remediate [vulnerability_id]",
	Short: "Apply a patch/remediation for a vulnerability to a host",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		vulnerabilityID := args[0]
		if remediateHost == "" {
			return fmt.Errorf("--host flag is required")
		}

		fmt.Printf("Remediating vulnerability %s on host %s...\n", vulnerabilityID, remediateHost)

		hostDetailsPath := filepath.Join(projectDir, "hosts", remediateHost, "details.json")
		hostData, err := os.ReadFile(hostDetailsPath)
		if err != nil {
			return fmt.Errorf("failed to read host details: %w", err)
		}

		var host hosts.Host
		if err := json.Unmarshal(hostData, &host); err != nil {
			return fmt.Errorf("failed to parse host details: %w", err)
		}

		playbookPath := filepath.Join("vulnerabilities", vulnerabilityID, "remediate.yml")
		if _, err := os.Stat(filepath.Join(projectDir, playbookPath)); os.IsNotExist(err) {
			return fmt.Errorf("remediate playbook not found for vulnerability %s", vulnerabilityID)
		}

		invPath, err := inventory.GenerateTemporary(projectDir, host)
		if err != nil {
			return fmt.Errorf("failed to generate temporary inventory: %w", err)
		}

		extraVars := make(map[string]interface{})
		if host.Access.RequiresBecomePassword {
			reader := bufio.NewReader(os.Stdin)
			pass := prompt.AskPassword(reader, fmt.Sprintf("Enter SUDO/Become password for %s@%s", host.Access.AnsibleUser, host.Address))
			if pass != "" {
				extraVars["ansible_become_pass"] = pass
			}
		}

		output, err := ansible.RunPlaybook(projectDir, playbookPath, invPath, extraVars)
		if err != nil {
			return err
		}

		status := "unknown"
		var failMsg string
		var stdoutMsg string
		var rollbackData map[string]interface{}
		for _, play := range output.Plays {
			for _, task := range play.Tasks {
				for _, hostResult := range task.Hosts {
					if hostResult.Unreachable || hostResult.Failed {
						if hostResult.Msg != "" {
							failMsg = hostResult.Msg
						} else if hostResult.Stderr != "" {
							failMsg = hostResult.Stderr
						}
					}
					if hostResult.Stdout != "" {
						stdoutMsg = hostResult.Stdout
					}
					if val, ok := hostResult.AnsibleFacts["theurgy_status"]; ok {
						if strVal, okStr := val.(string); okStr {
							status = strings.TrimSpace(strVal)
						}
					}
					if rbData, ok := hostResult.AnsibleFacts["theurgy_rollback_data"]; ok {
						if mapData, okMap := rbData.(map[string]interface{}); okMap {
							rollbackData = mapData
						}
					}
				}
			}
		}

		if status == "unknown" {
			if failMsg != "" {
				fmt.Printf("Ansible encountered an error: %s\n", failMsg)
			} else if stdoutMsg != "" {
				fmt.Printf("Ansible output (no status found): %s\n", stdoutMsg)
			} else {
				fmt.Printf("Ansible finished but no 'theurgy_status' fact was set and no error was reported.\n")
			}
		}

		fmt.Printf("Remediation result: %s\n", status)

		// Update patch-state.json
		statePath := filepath.Join(projectDir, "hosts", remediateHost, "patch-state.json")
		stateData, err := os.ReadFile(statePath)
		var patchState state.HostPatchState
		if err == nil {
			json.Unmarshal(stateData, &patchState)
		} else {
			patchState = state.HostPatchState{
				HostID:          remediateHost,
				Vulnerabilities: make(map[string]state.VulnerabilityState),
			}
		}

		if patchState.Vulnerabilities == nil {
			patchState.Vulnerabilities = make(map[string]state.VulnerabilityState)
		}

		vulnState := patchState.Vulnerabilities[vulnerabilityID]
		now := time.Now()
		vulnState.State = status
		vulnState.SetRemediatedAt(now)
		if rollbackData != nil {
			vulnState.RollbackData = rollbackData
		}
		patchState.Vulnerabilities[vulnerabilityID] = vulnState

		newStateData, _ := json.MarshalIndent(patchState, "", "  ")
		os.WriteFile(statePath, newStateData, 0644)

		// Append to patch-log.jsonl
		logEntry := map[string]interface{}{
			"timestamp":     state.FormatTime(now),
			"host":          remediateHost,
			"vulnerability": vulnerabilityID,
			"action":        fmt.Sprintf("remediated:%s", status),
		}
		logData, _ := json.Marshal(logEntry)

		logPath := filepath.Join(projectDir, "hosts", remediateHost, "patch-log.jsonl")
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			f.Write(logData)
			f.Write([]byte("\n"))
			f.Close()
		}

		return nil
	},
}

func init() {
	remediateCmd.Flags().StringVar(&remediateHost, "host", "", "Target host ID (required)")
	remediateCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(remediateCmd)
}
