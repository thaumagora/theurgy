package prompt

import (
	"bufio"
	"fmt"
	"os/exec"
	"strings"
)

// Ask prompts the user for string input.
func Ask(reader *bufio.Reader, question string, required bool) string {
	return AskWithDefault(reader, question, "", required)
}

// AskWithDefault prompts the user for string input, falling back to defaultValue if enter is pressed.
func AskWithDefault(reader *bufio.Reader, question, defaultValue string, required bool) string {
	promptStr := question
	if defaultValue != "" {
		promptStr = fmt.Sprintf("%s [%s]", question, defaultValue)
	}
	for {
		fmt.Printf("%s: ", promptStr)
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input != "" {
			return input
		}
		if defaultValue != "" {
			return defaultValue
		}
		if !required {
			return ""
		}
		fmt.Println("This field is required. Please provide a value.")
	}
}

// AskPassword prompts the user for a password, masking the input by disabling terminal echo.
func AskPassword(reader *bufio.Reader, question string) string {
	fmt.Printf("%s: ", question)
	
	// Disable echo
	exec.Command("stty", "-F", "/dev/tty", "-echo").Run()
	defer exec.Command("stty", "-F", "/dev/tty", "echo").Run()

	input, _ := reader.ReadString('\n')
	fmt.Println()
	return strings.TrimSpace(input)
}

// AskBool prompts the user for a boolean (y/N) input.
func AskBool(reader *bufio.Reader, question string) bool {
	for {
		fmt.Printf("%s (y/N): ", question)
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(strings.ToLower(input))
		if input == "y" || input == "yes" {
			return true
		}
		if input == "n" || input == "no" || input == "" {
			return false
		}
	}
}

// AskList prompts the user for a comma-separated list of strings.
func AskList(reader *bufio.Reader, question string) []string {
	fmt.Printf("%s (comma-separated): ", question)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input == "" {
		return []string{}
	}
	parts := strings.Split(input, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}
