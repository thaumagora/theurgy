package ansible

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
)

type PlaybookResult struct {
	Status string // "vulnerable", "not_vulnerable", "unknown"
}

type AnsibleOutput struct {
	Plays []struct {
		Tasks []struct {
			Hosts map[string]struct {
				Changed      bool              `json:"changed"`
				Failed       bool              `json:"failed"`
				AnsibleFacts map[string]string `json:"ansible_facts,omitempty"`
			} `json:"hosts"`
		} `json:"tasks"`
	} `json:"plays"`
}

func RunPlaybook(projectDir, playbookPath, inventoryPath string) (*PlaybookResult, error) {
	cmd := exec.Command("ansible-playbook", playbookPath, "-i", inventoryPath)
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

	status := "unknown"
	for _, play := range output.Plays {
		for _, task := range play.Tasks {
			for _, hostResult := range task.Hosts {
				if val, ok := hostResult.AnsibleFacts["theurgy_status"]; ok {
					status = val
				}
			}
		}
	}

	return &PlaybookResult{Status: status}, nil
}
