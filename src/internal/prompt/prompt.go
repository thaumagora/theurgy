package prompt

import (
	"bufio"
	"fmt"
	"strings"
)

// Ask prompts the user for string input.
func Ask(reader *bufio.Reader, question string, required bool) string {
	for {
		fmt.Printf("%s: ", question)
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input != "" {
			return input
		}
		if !required {
			return ""
		}
		fmt.Println("This field is required. Please provide a value.")
	}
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
