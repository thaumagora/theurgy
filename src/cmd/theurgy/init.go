package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize a new theurgy project",
	RunE: func(cmd *cobra.Command, args []string) error {
		return initializeProject(projectDir)
	},
}

func init() {
	rootCmd.AddCommand(initCmd)
}

func initializeProject(dir string) error {
	// 1 layer deep creation
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		err = os.Mkdir(dir, 0755)
		if err != nil {
			return fmt.Errorf("failed to create project directory: %w", err)
		}
		fmt.Printf("Created project directory: %s\n", dir)
	}

	alreadyProject := false
	if _, err := os.Stat(filepath.Join(dir, ".theurgy")); err == nil {
		alreadyProject = true
		fmt.Printf("Directory %s is already a Theurgy project. Checking for missing system directories...\n", dir)
	} else {
		fmt.Printf("Initializing new Theurgy project in %s...\n", dir)
	}

	dirsToCreate := []string{
		".theurgy",
		".theurgy/inventory",
		"hosts",
		"inventory",
		"logs",
		"reports",
		"reports/hosts",
		"reports/vulnerabilities",
		"state",
		"vulnerabilities",
	}

	for _, d := range dirsToCreate {
		fullPath := filepath.Join(dir, d)
		if _, err := os.Stat(fullPath); os.IsNotExist(err) {
			if err := os.MkdirAll(fullPath, 0755); err != nil {
				return err
			}
			if alreadyProject {
				fmt.Printf("Created missing directory: %s\n", d)
			} else {
				fmt.Printf("Created directory: %s\n", d)
			}

			// Seed with .gitkeep so git tracks empty dirs
			if !strings.HasPrefix(d, ".theurgy") {
				os.WriteFile(filepath.Join(fullPath, ".gitkeep"), []byte(""), 0644)
			}
		} else {
			if !alreadyProject {
				fmt.Printf("Directory already exists: %s\n", d)
			}
		}
	}

	// Check if git exists
	gitPath, err := exec.LookPath("git")
	if err == nil {
		// Create a basic .gitignore for the project
		gitignorePath := filepath.Join(dir, ".gitignore")
		if _, err := os.Stat(gitignorePath); os.IsNotExist(err) {
			gitignoreContent := ".theurgy/\nreports/*\n!reports/**/\n!reports/**/.gitkeep\n"
			os.WriteFile(gitignorePath, []byte(gitignoreContent), 0644)
			fmt.Println("Created .gitignore")
		} else {
			if !alreadyProject {
				fmt.Println(".gitignore already exists")
			}
		}

		gitDir := filepath.Join(dir, ".git")
		if _, err := os.Stat(gitDir); os.IsNotExist(err) {
			fmt.Println("Initializing git repository...")
			execGit(dir, gitPath, "init")
			execGit(dir, gitPath, "add", ".")
			execGit(dir, gitPath, "commit", "-m", "Initial Theurgy project setup")
			fmt.Println("Git repository initialized and initial commit created.")
		} else {
			if !alreadyProject {
				fmt.Println("Git repository already initialized.")
			}
		}
	} else {
		fmt.Println("Git not found, skipping git initialization and .gitignore creation.")
	}

	fmt.Println("Initialization complete.")
	return nil
}

func execGit(dir, gitPath string, args ...string) {
	cmd := exec.Command(gitPath, args...)
	cmd.Dir = dir
	cmd.Run()
}
