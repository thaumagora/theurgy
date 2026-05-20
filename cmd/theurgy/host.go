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
	"theurgy/internal/hosts"
	"theurgy/internal/prompt"
	"theurgy/internal/state"
)

var hostNew bool

var hostCmd = &cobra.Command{
	Use:   "host",
	Short: "Manage hosts",
	RunE: func(cmd *cobra.Command, args []string) error {
		if hostNew {
			return createNewHost()
		}
		return cmd.Help()
	},
}

func init() {
	hostCmd.Flags().BoolVar(&hostNew, "new", false, "Create a new host")
	rootCmd.AddCommand(hostCmd)
}

func createNewHost() error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("--- Create New Host ---")
	id := prompt.Ask(reader, "Host ID (primary identifier)", true)
	id = strings.ReplaceAll(id, " ", "-")

	dir := filepath.Join(projectDir, "hosts", id)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		return fmt.Errorf("host directory %s already exists", dir)
	}

	host := hosts.Host{
		HostID:    id,
		CreatedAt: time.Now(),
		Hostname:  prompt.Ask(reader, "Hostname", false),
		Address:   prompt.Ask(reader, "Address", false),
		Platform:  prompt.Ask(reader, "Platform", false),
		OSFamily:  prompt.Ask(reader, "OS Family", false),
		OSVersion: prompt.Ask(reader, "OS Version", false),
		Environment: prompt.Ask(reader, "Environment", false),
		InfrastructureContext: hosts.InfrastructureContext{
			Type:    prompt.Ask(reader, "Infrastructure Type (e.g., aws, on-prem)", false),
			Account: prompt.Ask(reader, "Infrastructure Account", false),
			Region:  prompt.Ask(reader, "Infrastructure Region", false),
		},
		Access: hosts.Access{
			AnsibleUser:            prompt.Ask(reader, "Ansible User", false),
			BecomeMethod:           prompt.Ask(reader, "Become Method (e.g., sudo)", false),
			RequiresBecomePassword: prompt.AskBool(reader, "Requires Become Password?"),
		},
		Tags: prompt.AskList(reader, "Tags"),
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create host directory: %w", err)
	}

	detailsPath := filepath.Join(dir, "details.json")
	detailsData, _ := json.MarshalIndent(host, "", "  ")
	if err := os.WriteFile(detailsPath, detailsData, 0644); err != nil {
		return err
	}

	statePath := filepath.Join(dir, "patch-state.json")
	initialState := state.HostPatchState{
		HostID:          id,
		Vulnerabilities: make(map[string]state.VulnerabilityState),
	}
	stateData, _ := json.MarshalIndent(initialState, "", "  ")
	if err := os.WriteFile(statePath, stateData, 0644); err != nil {
		return err
	}

	logPath := filepath.Join(dir, "patch-log.jsonl")
	if err := os.WriteFile(logPath, []byte{}, 0644); err != nil {
		return err
	}

	fmt.Printf("Successfully created host %s at %s\n", id, dir)
	return nil
}
