package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"theurgy/internal/ansible"
	"theurgy/internal/hosts"
	"theurgy/internal/inventory"
	"theurgy/internal/state"
)

var detectHost string

var detectCmd = &cobra.Command{
	Use:   "detect [vulnerability_id]",
	Short: "Check whether a host has been patched for a given vulnerability",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		vulnerabilityID := args[0]
		if detectHost == "" {
			return fmt.Errorf("--host flag is required")
		}
		
		fmt.Printf("Detecting vulnerability %s on host %s...\n", vulnerabilityID, detectHost)
		
		hostDetailsPath := filepath.Join(projectDir, "hosts", detectHost, "details.json")
		hostData, err := os.ReadFile(hostDetailsPath)
		if err != nil {
			return fmt.Errorf("failed to read host details: %w", err)
		}
		
		var host hosts.Host
		if err := json.Unmarshal(hostData, &host); err != nil {
			return fmt.Errorf("failed to parse host details: %w", err)
		}
		
		playbookPath := filepath.Join("vulnerabilities", vulnerabilityID, "detect.yml")
		if _, err := os.Stat(filepath.Join(projectDir, playbookPath)); os.IsNotExist(err) {
			return fmt.Errorf("detect playbook not found for vulnerability %s", vulnerabilityID)
		}

		invPath, err := inventory.GenerateTemporary(projectDir, host)
		if err != nil {
			return fmt.Errorf("failed to generate temporary inventory: %w", err)
		}

		result, err := ansible.RunPlaybook(projectDir, playbookPath, invPath)
		if err != nil {
			return err
		}

		fmt.Printf("Detection result: %s\n", result.Status)

		// Update patch-state.json
		statePath := filepath.Join(projectDir, "hosts", detectHost, "patch-state.json")
		stateData, err := os.ReadFile(statePath)
		var patchState state.HostPatchState
		if err == nil {
			json.Unmarshal(stateData, &patchState)
		} else {
			patchState = state.HostPatchState{
				HostID:          detectHost,
				Vulnerabilities: make(map[string]state.VulnerabilityState),
			}
		}

		if patchState.Vulnerabilities == nil {
			patchState.Vulnerabilities = make(map[string]state.VulnerabilityState)
		}

		vulnState := patchState.Vulnerabilities[vulnerabilityID]
		now := time.Now()
		vulnState.State = result.Status
		vulnState.LastCheckedAt = now
		if vulnState.FirstDetectedAt.IsZero() && result.Status == "vulnerable" {
			vulnState.FirstDetectedAt = now
		}
		patchState.Vulnerabilities[vulnerabilityID] = vulnState

		newStateData, _ := json.MarshalIndent(patchState, "", "  ")
		os.WriteFile(statePath, newStateData, 0644)

		// Append to patch-log.jsonl
		logEntry := map[string]interface{}{
			"timestamp":     now.Format(time.RFC3339),
			"host":          detectHost,
			"vulnerability": vulnerabilityID,
			"action":        fmt.Sprintf("detected:%s", result.Status),
		}
		logData, _ := json.Marshal(logEntry)
		
		logPath := filepath.Join(projectDir, "hosts", detectHost, "patch-log.jsonl")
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
	detectCmd.Flags().StringVar(&detectHost, "host", "", "Target host ID (required)")
	detectCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(detectCmd)
}
