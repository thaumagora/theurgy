package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"theurgy/internal/ansible"
	"theurgy/internal/hosts"
	"theurgy/internal/inventory"
	"theurgy/internal/prompt"
	"theurgy/internal/state"
)

var rollbackHost string

var rollbackCmd = &cobra.Command{
	Use:   "rollback [vulnerability_id]",
	Short: "Rollback a patch/remediation for a vulnerability on a host",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		vulnerabilityID := args[0]
		if rollbackHost == "" {
			return fmt.Errorf("--host flag is required")
		}
		
		fmt.Printf("Rolling back vulnerability %s on host %s...\n", vulnerabilityID, rollbackHost)
		
		hostDetailsPath := filepath.Join(projectDir, "hosts", rollbackHost, "details.json")
		hostData, err := os.ReadFile(hostDetailsPath)
		if err != nil {
			return fmt.Errorf("failed to read host details: %w", err)
		}
		
		var host hosts.Host
		if err := json.Unmarshal(hostData, &host); err != nil {
			return fmt.Errorf("failed to parse host details: %w", err)
		}
		
		playbookPath := filepath.Join("vulnerabilities", vulnerabilityID, "rollback.yml")
		if _, err := os.Stat(filepath.Join(projectDir, playbookPath)); os.IsNotExist(err) {
			return fmt.Errorf("rollback playbook not found for vulnerability %s", vulnerabilityID)
		}

		invPath, err := inventory.GenerateTemporary(projectDir, host)
		if err != nil {
			return fmt.Errorf("failed to generate temporary inventory: %w", err)
		}

		// Load patch state early to get RollbackData
		statePath := filepath.Join(projectDir, "hosts", rollbackHost, "patch-state.json")
		stateData, err := os.ReadFile(statePath)
		var patchState state.HostPatchState
		if err == nil {
			json.Unmarshal(stateData, &patchState)
		} else {
			patchState = state.HostPatchState{
				HostID:          rollbackHost,
				Vulnerabilities: make(map[string]state.VulnerabilityState),
			}
		}

		if patchState.Vulnerabilities == nil {
			patchState.Vulnerabilities = make(map[string]state.VulnerabilityState)
		}
		vulnState := patchState.Vulnerabilities[vulnerabilityID]

		extraVars := make(map[string]interface{})
		if host.Access.RequiresBecomePassword {
			reader := bufio.NewReader(os.Stdin)
			pass := prompt.AskPassword(reader, fmt.Sprintf("Enter SUDO/Become password for %s@%s", host.Access.AnsibleUser, host.Address))
			if pass != "" {
				extraVars["ansible_become_pass"] = pass
			}
		}

		if vulnState.RollbackData != nil {
			extraVars["theurgy_rollback_data"] = vulnState.RollbackData
		}

		output, err := ansible.RunPlaybook(projectDir, playbookPath, invPath, extraVars)
		if err != nil {
			return err
		}

		status := "unknown"
		var failMsg string
		var stdoutMsg string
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

		fmt.Printf("Rollback result: %s\n", status)

		now := time.Now()
		vulnState.State = status
		vulnState.SetRolledBackAt(now)
		
		// Clear out the verified and remediated timestamps since we just undid the patch!
		vulnState.VerifiedAt = ""
		vulnState.RemediatedAt = ""
		
		patchState.Vulnerabilities[vulnerabilityID] = vulnState

		newStateData, _ := json.MarshalIndent(patchState, "", "  ")
		os.WriteFile(statePath, newStateData, 0644)

		// Append to patch-log.jsonl
		logEntry := map[string]interface{}{
			"timestamp":     state.FormatTime(now),
			"host":          rollbackHost,
			"vulnerability": vulnerabilityID,
			"action":        fmt.Sprintf("rolled_back:%s", status),
		}
		logData, _ := json.Marshal(logEntry)
		
		logPath := filepath.Join(projectDir, "hosts", rollbackHost, "patch-log.jsonl")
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
	rollbackCmd.Flags().StringVar(&rollbackHost, "host", "", "Target host ID (required)")
	rollbackCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(rollbackCmd)
}
