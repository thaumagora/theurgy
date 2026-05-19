package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var projectDir string

var rootCmd = &cobra.Command{
	Use:   "thurible",
	Short: "Theurgy CLI for vulnerability remediation orchestration",
	Long:  `thurible is the primary CLI tool for Theurgy, managing hosts, vulnerabilities, and orchestrating Ansible playbooks.`,
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&projectDir, "project-dir", "d", ".", "Root directory for the Theurgy project data")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
