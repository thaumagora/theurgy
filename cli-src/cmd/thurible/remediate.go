package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var remediateHost string

var remediateCmd = &cobra.Command{
	Use:   "remediate [vulnerability_id]",
	Short: "Apply a remediation or mitigation to a given host for a given vulnerability",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		vulnerabilityID := args[0]
		if remediateHost == "" {
			return fmt.Errorf("--host flag is required")
		}
		fmt.Printf("Remediating vulnerability %s on host %s\n", vulnerabilityID, remediateHost)
		// TODO: Implement remediation logic
		return nil
	},
}

func init() {
	remediateCmd.Flags().StringVar(&remediateHost, "host", "", "Target host ID (required)")
	remediateCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(remediateCmd)
}
