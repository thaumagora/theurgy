package hosts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func GetHostPaths(projectDir string) ([]string, error) {
	hostsDir := filepath.Join(projectDir, "hosts")
	entries, err := os.ReadDir(hostsDir)
	if err != nil {
		return nil, err
	}

	var hostDirPaths []string
	for _, hDir := range entries {
		if hDir.IsDir() {
			hostDirPaths = append(hostDirPaths, filepath.Join(hostsDir, hDir.Name()))
		}
	}

	return hostDirPaths, nil
}

func LoadDetails(detailsFilePath string) (Host, error) {
	data, err := LoadDetailsJson(detailsFilePath)
	if err != nil {
		return Host{}, err
	}

	var hostDetails Host
	if err := json.Unmarshal(data, &hostDetails); err != nil {
		return Host{}, fmt.Errorf("Failed to parse host details. json: %v\n", err)
	}

	return hostDetails, nil
}

func LoadDetailsJson(detailsFilePath string) ([]byte, error) {
	jsonText, err := os.ReadFile(detailsFilePath)
	if err != nil {
		return nil, err
	}

	return jsonText, nil
}
