package vulnerabilities

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func GetAllVulnIDs(projectDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(projectDir, "vulnerabilities"))

	if err != nil {
		return nil, err
	}

	var vulnIDs []string
	for _, e := range entries {
		if e.IsDir() {
			vulnIDs = append(vulnIDs, e.Name())
		}
	}

	return vulnIDs, nil
}

func GetVulnPath(projectDir, vulnID string) (string, error) {
	vulnPath := filepath.Join(projectDir, "vulnerabilities", vulnID)
	_, err := os.Stat(vulnPath)
	if err != nil {
		return "", err
	}

	return vulnPath, nil
}

func GetAllVulnPaths(projectDir string) ([]string, error) {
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

func LoadDetails(vulnPath string) (Vulnerability, error) {
	jsonText, err := LoadDetailsJson(vulnPath)

	if err != nil {
		return Vulnerability{}, err
	}

	var vulnDetails Vulnerability
	if err := json.Unmarshal(jsonText, &vulnDetails); err != nil {
		return Vulnerability{}, fmt.Errorf("Failed to parse vulnerability details. json %v\n", err)
	}

	return vulnDetails, nil
}

func LoadDetailsJson(vulnPath string) ([]byte, error) {
	detailsFilePath := filepath.Join(vulnPath, "details.json")
	jsonText, err := os.ReadFile(detailsFilePath)

	if err != nil {
		return nil, err
	}

	return jsonText, nil
}

func Load(projectDir, vulnID string) (Vulnerability, error) {
	vulnPath, err := GetVulnPath(projectDir, vulnID)
	if err != nil {
		return Vulnerability{}, err
	}

	return LoadDetails(vulnPath)
}
