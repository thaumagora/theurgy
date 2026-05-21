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
	"theurgy/internal/resolver"
	"theurgy/internal/state"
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

		hostIDs, err := resolver.ResolveTargets(projectDir, "hosts", remediateHost)
		if err != nil {
			return err
		}

		var targetHosts []hosts.Host
		for _, hid := range hostIDs {
			hostData, err := os.ReadFile(filepath.Join(projectDir, "hosts", hid, "details.json"))
			if err == nil {
				var h hosts.Host
				if json.Unmarshal(hostData, &h) == nil {
					targetHosts = append(targetHosts, h)
				}
			}
		}

		if len(targetHosts) == 0 {
			return fmt.Errorf("no valid hosts resolved")
		}
		
		fmt.Printf("Remediating vulnerability %s on %d host(s)...\n", vulnerabilityID, len(targetHosts))

		playbookPath := filepath.Join(projectDir, "vulnerabilities", vulnerabilityID, "remediate.yml")
		if _, err := os.Stat(playbookPath); os.IsNotExist(err) {
			return fmt.Errorf("remediate playbook not found for vulnerability %s", vulnerabilityID)
		}

		passwords := make(map[string]string)
		for _, host := range targetHosts {
			if host.Access.RequiresBecomePassword {
				reader := bufio.NewReader(os.Stdin)
				pass := prompt.AskPassword(reader, fmt.Sprintf("Enter SUDO/Become password for %s@%s (%s)", host.Access.AnsibleUser, host.Address, host.HostID))
				if pass != "" {
					passwords[host.HostID] = pass
				}
			}
		}

		invPath, err := inventory.GenerateTemporary(projectDir, targetHosts, passwords, nil)
		if err != nil {
			return fmt.Errorf("failed to generate temporary inventory: %w", err)
		}

		extraVars := make(map[string]interface{})
		
		fmt.Printf("Running Ansible playbook against %d hosts... (This may take a while)\n", len(targetHosts))
		output, err := ansible.RunPlaybook(projectDir, playbookPath, invPath, extraVars)
		if err != nil {
			return err
		}

		hostStatuses := make(map[string]string)
		hostFailures := make(map[string]string)
		hostRollbackData := make(map[string]map[string]interface{})

		for _, play := range output.Plays {
			for _, task := range play.Tasks {
				for hid, hostResult := range task.Hosts {
					if hostResult.Unreachable || hostResult.Failed {
						if hostResult.Msg != "" {
							hostFailures[hid] = hostResult.Msg
						} else if hostResult.Stderr != "" {
							hostFailures[hid] = hostResult.Stderr
						}
					}
					if val, ok := hostResult.AnsibleFacts["theurgy_status"]; ok {
						if strVal, okStr := val.(string); okStr {
							hostStatuses[hid] = strings.TrimSpace(strVal)
						}
					}
					if rbData, ok := hostResult.AnsibleFacts["theurgy_rollback_data"]; ok {
						if mapData, okMap := rbData.(map[string]interface{}); okMap {
							hostRollbackData[hid] = mapData
						}
					}
				}
			}
		}

		for _, host := range targetHosts {
			status := hostStatuses[host.HostID]
			if status == "" {
				status = "unknown"
			}
			
			if status == "unknown" && hostFailures[host.HostID] != "" {
				fmt.Printf("[%s] Ansible encountered an error: %s\n", host.HostID, hostFailures[host.HostID])
			}
			
			fmt.Printf("[%s] Remediate result: %s\n", host.HostID, status)

			statePath := filepath.Join(projectDir, "hosts", host.HostID, "patch-state.json")
			stateData, err := os.ReadFile(statePath)
			var patchState state.HostPatchState
			if err == nil {
				json.Unmarshal(stateData, &patchState)
			} else {
				patchState = state.HostPatchState{
					HostID:          host.HostID,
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
			if rbData, ok := hostRollbackData[host.HostID]; ok {
				vulnState.RollbackData = rbData
			}
			patchState.Vulnerabilities[vulnerabilityID] = vulnState

			newStateData, _ := json.MarshalIndent(patchState, "", "  ")
			os.WriteFile(statePath, newStateData, 0644)

			logPath := filepath.Join(projectDir, "hosts", host.HostID, "patch-log.jsonl")
			logEntry := map[string]interface{}{
				"timestamp":     now.Format(time.RFC3339),
				"vulnerability": vulnerabilityID,
				"action":        "remediate - result: " + status,
			}
			logData, _ := json.Marshal(logEntry)
			f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			f.Write(logData)
			f.WriteString("\n")
			f.Close()
		}

		return nil
	},
}

func init() {
	remediateCmd.Flags().StringVar(&remediateHost, "host", "", "Target host ID(s) or tags")
	rootCmd.AddCommand(remediateCmd)
}
