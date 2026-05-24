package main

import (
	"fmt"
	"strings"
	"theurgy/internal/hosts"
	"theurgy/internal/resolver"
	"theurgy/internal/vulnerabilities"

	"github.com/spf13/cobra"
)

var searchHosts string
var searchVulns string

var searchCmd = &cobra.Command{
	Use:   "search",
	Short: "Search for hosts or vulnerabilities matching search pattern",
	RunE: func(cmd *cobra.Command, args []string) error {
		if searchHosts == "" && searchVulns == "" {
			return fmt.Errorf("Search pattern is required!")
		}
		if searchHosts != "" && searchVulns != "" {
			return fmt.Errorf("Cannot search for both hosts and vulnerabilities at once!")
		}

		if searchHosts != "" {
			var matchedHostIDs []string
			var err error

			if strings.HasPrefix(strings.ToLower(searchHosts), "tags:") {
				matchedHostIDs, err = resolver.ResolveTargets(projectDir, "hosts", searchHosts)
				if err != nil {
					return err
				}
			} else {
				hostIDs, err := hosts.GetAllHostIDs(projectDir)
				if err != nil {
					return err
				}

				for _, hid := range hostIDs {
					details, err := hosts.Load(projectDir, hid)
					if err != nil {
						return err
					}

					match := false
					if strings.Contains(details.HostID, searchHosts) {
						match = true
					} else if strings.Contains(details.Hostname, searchHosts) {
						match = true
					} else if strings.Contains(details.Platform, searchHosts) {
						match = true
					} else if strings.Contains(details.OSFamily, searchHosts) {
						match = true
					} else if strings.Contains(details.OSVersion, searchHosts) {
						match = true
					} else if strings.Contains(details.Environment, searchHosts) {
						match = true
					} else if strings.Contains(details.InfrastructureContext.Type, searchHosts) {
						match = true
					} else if strings.Contains(details.InfrastructureContext.Account, searchHosts) {
						match = true
					} else if strings.Contains(details.InfrastructureContext.Region, searchHosts) {
						match = true
					} else if strings.Contains(details.Access.AnsibleUser, searchHosts) {
						match = true
					} else if strings.Contains(details.Access.Port, searchHosts) {
						match = true
					} else if strings.Contains(details.Access.SSHKeyPath, searchHosts) {
						match = true
					} else if strings.Contains(details.Access.BecomeMethod, searchHosts) {
						match = true
					}

					if match {
						matchedHostIDs = append(matchedHostIDs, details.HostID)
					}
				}
			}

			if len(matchedHostIDs) == 0 {
				fmt.Printf("No matches found for search: %s\n", searchHosts)
				return nil
			}

			for i, hid := range matchedHostIDs {
				fmt.Printf("%s", hid)
				if (i + 1) < len(matchedHostIDs) {
					fmt.Printf(",")
				}
			}
			fmt.Printf("\n")
		} else if searchVulns != "" {
			var matchedVulnIDs []string
			var err error

			if strings.HasPrefix(strings.ToLower(searchVulns), "tags:") {
				matchedVulnIDs, err = resolver.ResolveTargets(projectDir, "vulnerabilities", searchVulns)

				if err != nil {
					return err
				}
			} else {
				vulnIDs, err := vulnerabilities.GetAllVulnIDs(projectDir)
				if err != nil {
					return err
				}

				for _, vid := range vulnIDs {
					details, err := vulnerabilities.Load(projectDir, vid)
					if err != nil {
						return err
					}

					match := false
					if strings.Contains(details.VulnerabilityID, searchVulns) {
						match = true
					} else if strings.Contains(details.Title, searchVulns) {
						match = true
					} else if strings.Contains(details.Status, searchVulns) {
						match = true
					} else if strings.Contains(details.Severity, searchVulns) {
						match = true
					} else {
						for _, cve := range details.CVEs {
							if strings.Contains(cve, searchVulns) {
								match = true
								break
							}
						}
					}

					if match {
						matchedVulnIDs = append(matchedVulnIDs, details.VulnerabilityID)
					}
				}
			}

			if len(matchedVulnIDs) == 0 {
				fmt.Printf("No matches found for search: %s\n", searchVulns)
				return nil
			}

			for i, vid := range matchedVulnIDs {
				fmt.Printf("%s", vid)
				if (i + 1) < len(matchedVulnIDs) {
					fmt.Printf(",")
				}
			}
			fmt.Printf("\n")
		}

		return nil
	},
}

func init() {
	searchCmd.Flags().StringVar(&searchHosts, "host", "", "Host search pattern")
	searchCmd.Flags().StringVar(&searchVulns, "vuln", "", "Vulnerability search pattern")
	rootCmd.AddCommand(searchCmd)
}
