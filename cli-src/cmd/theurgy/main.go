package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

var projectDir string

var rootCmd = &cobra.Command{
	Use:   "theurgy",
	Short: "Theurgy CLI for vulnerability remediation orchestration",
	Long:  `Theurgy is a repository-driven CVE remediation and patch orchestration system.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Name() == "init" || cmd.Name() == "help" {
			return nil
		}

		theurgyDir := filepath.Join(projectDir, ".theurgy")
		if stat, err := os.Stat(theurgyDir); os.IsNotExist(err) || !stat.IsDir() {
			return fmt.Errorf("fatal: '%s' is not a valid theurgy project (missing .theurgy directory)", projectDir)
		}
		return nil
	},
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
