package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Render human-readable reports",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Println("Generating reports...")
		// TODO: Implement report rendering logic
		return nil
	},
}

func init() {
	rootCmd.AddCommand(reportCmd)
}
