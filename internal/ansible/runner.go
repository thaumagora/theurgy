package ansible

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

type AnsibleOutput struct {
	Stats map[string]struct {
		Changed     int `json:"changed"`
		Failures    int `json:"failures"`
		Ignored     int `json:"ignored"`
		Ok          int `json:"ok"`
		Rescued     int `json:"rescued"`
		Skipped     int `json:"skipped"`
		Unreachable int `json:"unreachable"`
	} `json:"stats"`
	Plays []struct {
		Tasks []struct {
			Task struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]struct {
				Changed      bool                   `json:"changed"`
				Failed       bool                   `json:"failed"`
				Skipped      bool                   `json:"skipped"`
				Unreachable  bool                   `json:"unreachable"`
				Msg          string                 `json:"msg"`
				Stdout       string                 `json:"stdout"`
				Stderr       string                 `json:"stderr"`
				AnsibleFacts map[string]interface{} `json:"ansible_facts,omitempty"`
			} `json:"hosts"`
		} `json:"tasks"`
	} `json:"plays"`
}

func RunPlaybook(projectDir, playbookPath, inventoryPath string, extraVars map[string]interface{}) (*AnsibleOutput, error) {
	absPlaybookPath, _ := filepath.Abs(playbookPath)
	absInventoryPath, _ := filepath.Abs(inventoryPath)
	cmdArgs := []string{absPlaybookPath, "-i", absInventoryPath}
	if len(extraVars) > 0 {
		extraVarsJSON, err := json.Marshal(extraVars)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal extra vars: %w", err)
		}
		cmdArgs = append(cmdArgs, "-e", string(extraVarsJSON))
	}

	cmd := exec.Command("ansible-playbook", cmdArgs...)
	cmd.Env = append(os.Environ(), "ANSIBLE_STDOUT_CALLBACK=json")
	cmd.Dir = projectDir

	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr

	// We ignore the error return from cmd.Run() because Ansible returns non-zero
	// on play failures (like a grep failing), but we just want to parse the JSON output.
	_ = cmd.Run()

	if out.Len() == 0 {
		return nil, fmt.Errorf("ansible returned no output. stderr: %s", stderr.String())
	}

	var output AnsibleOutput
	if err := json.Unmarshal(out.Bytes(), &output); err != nil {
		return nil, fmt.Errorf("failed to parse ansible json output: %w\nOutput: %s\nStderr: %s", err, out.String(), stderr.String())
	}

	// DEBUG: Dump raw JSON so we can inspect what Ansible actually returned
	_ = os.WriteFile(filepath.Join(projectDir, "logs", "last-ansible-run.json"), out.Bytes(), 0644)

	return &output, nil
}
