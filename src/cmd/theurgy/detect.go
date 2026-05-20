package main

import (
	"fmt"

	"github.com/spf13/cobra"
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
		fmt.Printf("Detecting vulnerability %s on host %s\n", vulnerabilityID, detectHost)
		// TODO: Load host and vulnerability details
		// TODO: Generate temporary Ansible inventory in .theurgy/inventory/
		// TODO: Run ansible-playbook with ANSIBLE_STDOUT_CALLBACK=json
		// TODO: Parse results and update patch state
		return nil
	},
}

func init() {
	detectCmd.Flags().StringVar(&detectHost, "host", "", "Target host ID (required)")
	detectCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(detectCmd)
}
