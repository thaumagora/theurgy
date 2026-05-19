package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var verifyHost string

var verifyCmd = &cobra.Command{
	Use:   "verify [vulnerability_id]",
	Short: "Verify that a patch or mitigation was successfully applied",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		vulnerabilityID := args[0]
		if verifyHost == "" {
			return fmt.Errorf("--host flag is required")
		}
		fmt.Printf("Verifying vulnerability %s on host %s\n", vulnerabilityID, verifyHost)
		// TODO: Implement verification logic
		return nil
	},
}

func init() {
	verifyCmd.Flags().StringVar(&verifyHost, "host", "", "Target host ID (required)")
	verifyCmd.MarkFlagRequired("host")
	rootCmd.AddCommand(verifyCmd)
}
