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
	"theurgy/internal/discovery"
	"theurgy/internal/hosts"
	"theurgy/internal/prompt"
	"theurgy/internal/state"
)

var hostNew bool
var hostDiscover bool
var hostIDFlag string

var hostCmd = &cobra.Command{
	Use:   "host",
	Short: "Manage hosts",
	RunE: func(cmd *cobra.Command, args []string) error {
		if hostNew {
			return createNewHost(args)
		}
		if hostDiscover {
			return discoverExistingHost(args)
		}
		return cmd.Help()
	},
}

func init() {
	hostCmd.Flags().BoolVar(&hostNew, "new", false, "Create a new host")
	hostCmd.Flags().BoolVar(&hostDiscover, "discover", false, "Discover metadata for an existing host")
	hostCmd.Flags().StringVar(&hostIDFlag, "host-id", "", "Specify host ID (used with --new)")
	rootCmd.AddCommand(hostCmd)
}

func createNewHost(args []string) error {
	reader := bufio.NewReader(os.Stdin)

	var defaultUser, defaultAddress string
	if len(args) > 0 {
		parts := strings.SplitN(args[0], "@", 2)
		if len(parts) == 2 {
			defaultUser = parts[0]
			defaultAddress = parts[1]
		} else {
			defaultAddress = parts[0]
		}
	}

	fmt.Println("--- Create New Host ---")
	
	id := hostIDFlag
	if id == "" {
		id = prompt.Ask(reader, "Host ID (primary identifier)", true)
	} else {
		fmt.Printf("Using Host ID: %s\n", id)
	}
	id = strings.ReplaceAll(id, " ", "-")

	dir := filepath.Join(projectDir, "hosts", id)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		return fmt.Errorf("host directory %s already exists", dir)
	}

	var disc *discovery.DiscoveredData
	if defaultAddress != "" {
		fmt.Printf("Attempting auto-discovery on %s...\n", args[0])
		var err error
		disc, err = discovery.DiscoverOverSSH(defaultUser, defaultAddress)
		if err != nil {
			fmt.Printf("Discovery failed: %v\nFalling back to manual entry.\n", err)
		} else {
			fmt.Println("Discovery successful!")
		}
	}

	if disc == nil {
		disc = &discovery.DiscoveredData{}
	}

	host := hosts.Host{
		HostID:    id,
		CreatedAt: time.Now(),
		Hostname:  prompt.AskWithDefault(reader, "Hostname", disc.Hostname, false),
		Address:   prompt.AskWithDefault(reader, "Address", defaultAddress, false),
		Platform:  prompt.AskWithDefault(reader, "Platform", disc.Platform, false),
		OSFamily:  prompt.AskWithDefault(reader, "OS Family", disc.OSFamily, false),
		OSVersion: prompt.AskWithDefault(reader, "OS Version", disc.OSVersion, false),
		Environment: prompt.Ask(reader, "Environment", false),
		InfrastructureContext: hosts.InfrastructureContext{
			Type:    prompt.Ask(reader, "Infrastructure Type (e.g., aws, on-prem)", false),
			Account: prompt.Ask(reader, "Infrastructure Account", false),
			Region:  prompt.Ask(reader, "Infrastructure Region", false),
		},
		Access: hosts.Access{
			AnsibleUser:            prompt.AskWithDefault(reader, "Ansible User", defaultUser, false),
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

func discoverExistingHost(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("host identifier required for --discover")
	}
	id := args[0]
	
	detailsPath := filepath.Join(projectDir, "hosts", id, "details.json")
	data, err := os.ReadFile(detailsPath)
	if err != nil {
		return fmt.Errorf("failed to read host details (does the host exist?): %w", err)
	}

	var host hosts.Host
	if err := json.Unmarshal(data, &host); err != nil {
		return fmt.Errorf("failed to parse details.json: %w", err)
	}

	if host.Address == "" {
		return fmt.Errorf("host %s does not have an address configured for discovery", id)
	}

	fmt.Printf("Attempting auto-discovery on %s...\n", host.Address)
	disc, err := discovery.DiscoverOverSSH(host.Access.AnsibleUser, host.Address)
	if err != nil {
		return err
	}

	updated := false
	if disc.Hostname != "" && host.Hostname != disc.Hostname {
		fmt.Printf("Discovered Hostname: %s (was %s)\n", disc.Hostname, host.Hostname)
		host.Hostname = disc.Hostname
		updated = true
	}
	if disc.Platform != "" && host.Platform != disc.Platform {
		fmt.Printf("Discovered Platform: %s (was %s)\n", disc.Platform, host.Platform)
		host.Platform = disc.Platform
		updated = true
	}
	if disc.OSFamily != "" && host.OSFamily != disc.OSFamily {
		fmt.Printf("Discovered OS Family: %s (was %s)\n", disc.OSFamily, host.OSFamily)
		host.OSFamily = disc.OSFamily
		updated = true
	}
	if disc.OSVersion != "" && host.OSVersion != disc.OSVersion {
		fmt.Printf("Discovered OS Version: %s (was %s)\n", disc.OSVersion, host.OSVersion)
		host.OSVersion = disc.OSVersion
		updated = true
	}

	if updated {
		detailsData, _ := json.MarshalIndent(host, "", "  ")
		if err := os.WriteFile(detailsPath, detailsData, 0644); err != nil {
			return fmt.Errorf("failed to save updated details: %w", err)
		}
		fmt.Println("Host details updated successfully.")
	} else {
		fmt.Println("No new metadata discovered. Host details are already up to date.")
	}

	return nil
}
