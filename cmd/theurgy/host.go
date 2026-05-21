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
	"theurgy/internal/resolver"
	"theurgy/internal/state"
)

var hostNew bool
var hostDiscover bool
var hostIDFlag string
var hostsFlag string

var hostCmd = &cobra.Command{
	Use:   "host",
	Short: "Manage hosts",
	RunE: func(cmd *cobra.Command, args []string) error {
		if hostNew {
			return createNewHosts(args)
		}
		if hostDiscover {
			return discoverExistingHosts(args)
		}
		return cmd.Help()
	},
}

func init() {
	hostCmd.Flags().BoolVar(&hostNew, "new", false, "Create new host(s)")
	hostCmd.Flags().BoolVar(&hostDiscover, "discover", false, "Discover metadata for an existing host")
	hostCmd.Flags().StringVar(&hostIDFlag, "host-id", "", "Specify host ID (used with --new)")
	hostCmd.Flags().StringVar(&hostsFlag, "hosts", "", "Comma-separated list of host IDs to create (used with --new)")
	rootCmd.AddCommand(hostCmd)
}

func createNewHosts(args []string) error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("--- Create New Host(s) ---")

	var targets []string
	if len(args) > 0 {
		parts := strings.Split(args[0], ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				targets = append(targets, p)
			}
		}
	} else if hostsFlag != "" {
		parts := strings.Split(hostsFlag, ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				targets = append(targets, p)
			}
		}
	} else if hostIDFlag != "" {
		targets = append(targets, hostIDFlag)
	}

	if len(targets) == 0 {
		targets = append(targets, "")
	}

	for _, target := range targets {
		var defaultUser, defaultAddress string
		if target != "" {
			parts := strings.SplitN(target, "@", 2)
			if len(parts) == 2 {
				defaultUser = parts[0]
				defaultAddress = parts[1]
			} else {
				defaultAddress = parts[0]
			}
		}

		if target != "" {
			fmt.Printf("\n--- Configuring Host Target: %s ---\n", target)
		} else {
			fmt.Printf("\n--- Configuring New Host ---\n")
		}

		var disc *discovery.DiscoveredData
		if defaultAddress != "" {
			fmt.Printf("Attempting auto-discovery on %s...\n", defaultAddress)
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

		defaultID := defaultAddress
		if disc.Hostname != "" {
			defaultID = disc.Hostname
		}

		var id string
		for {
			id = prompt.AskWithDefault(reader, "Host ID (primary identifier)", defaultID, true)
			id = strings.ReplaceAll(id, " ", "-")
			if err := resolver.ValidateID(id); err != nil {
				fmt.Printf("Invalid Host ID: %v\n", err)
				continue
			}
			
			dir := filepath.Join(projectDir, "hosts", id)
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				fmt.Printf("Host directory %s already exists. Please choose a different ID.\n", dir)
				continue
			}
			break
		}

		dir := filepath.Join(projectDir, "hosts", id)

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
				Port:                   prompt.Ask(reader, "SSH Port (leave blank to rely on ~/.ssh/config or default 22)", false),
				SSHKeyPath:             prompt.Ask(reader, "SSH Key Path (leave blank to rely on ~/.ssh/config)", false),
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
	}

	return nil
}

func discoverExistingHosts(args []string) error {
	var query string
	if len(args) > 0 {
		query = args[0]
	} else if hostsFlag != "" {
		query = hostsFlag
	} else if hostIDFlag != "" {
		query = hostIDFlag
	} else {
		return fmt.Errorf("host identifier or query required for --discover")
	}

	ids, err := resolver.ResolveTargets(projectDir, "hosts", query)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		fmt.Println("No hosts found matching query.")
		return nil
	}

	for _, id := range ids {
		fmt.Printf("\n--- Discovering Host: %s ---\n", id)
		detailsPath := filepath.Join(projectDir, "hosts", id, "details.json")
		data, err := os.ReadFile(detailsPath)
		if err != nil {
			fmt.Printf("Failed to read host details: %v\n", err)
			continue
		}

		var host hosts.Host
		if err := json.Unmarshal(data, &host); err != nil {
			fmt.Printf("Failed to parse details.json: %v\n", err)
			continue
		}

		if host.Address == "" {
			fmt.Printf("Host %s does not have an address configured for discovery\n", id)
			continue
		}

		fmt.Printf("Attempting auto-discovery on %s...\n", host.Address)
		disc, err := discovery.DiscoverOverSSH(host.Access.AnsibleUser, host.Address)
		if err != nil {
			fmt.Printf("Discovery failed for %s: %v\n", id, err)
			continue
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
				fmt.Printf("Failed to save updated details for %s: %v\n", id, err)
			} else {
				fmt.Println("Host details updated successfully.")
			}
		} else {
			fmt.Println("No new metadata discovered. Host details are already up to date.")
		}
	}

	return nil
}
