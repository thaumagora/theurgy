package vulnerabilities

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func GetVulnPaths(projectDir string) ([]string, error) {
	vulnDir := filepath.Join(projectDir, "vulnerabilities")
	entries, err := os.ReadDir(vulnDir)

	if err != nil {
		return nil, err
	}

	var vulnDirPaths []string
	for _, vDir := range entries {
		if vDir.IsDir() {
			vulnDirPaths = append(vulnDirPaths, filepath.Join(vulnDir, vDir.Name()))
		}
	}

	return vulnDirPaths, nil
}

func LoadDetails(detailsFilePath string) (Vulnerability, error) {
	jsonText, err := LoadDetailsJson(detailsFilePath)

	if err != nil {
		return Vulnerability{}, err
	}

	var vulnDetails Vulnerability
	if err := json.Unmarshal(jsonText, &vulnDetails); err != nil {
		return Vulnerability{}, fmt.Errorf("Failed to parse vulnerability details. json %v\n", err)
	}

	return vulnDetails, nil
}

func LoadDetailsJson(detailsFilePath string) ([]byte, error) {
	jsonText, err := os.ReadFile(detailsFilePath)

	if err != nil {
		return nil, err
	}

	return jsonText, nil
}
