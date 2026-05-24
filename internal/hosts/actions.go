package hosts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func GetAllHostIDs(projectDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(projectDir, "hosts"))

	if err != nil {
		return nil, err
	}

	var hostIDs []string
	for _, e := range entries {
		if e.IsDir() {
			hostIDs = append(hostIDs, e.Name())
		}
	}

	return hostIDs, nil
}

func GetHostPath(projectDir, hostID string) (string, error) {
	hostPath := filepath.Join(projectDir, "hosts", hostID)
	_, err := os.Stat(hostPath)
	if err != nil {
		return "", err
	}

	return hostPath, nil
}

func GetAllHostPaths(projectDir string) ([]string, error) {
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

func LoadDetails(hostPath string) (Host, error) {
	data, err := LoadDetailsJson(hostPath)
	if err != nil {
		return Host{}, err
	}

	var hostDetails Host
	if err := json.Unmarshal(data, &hostDetails); err != nil {
		return Host{}, fmt.Errorf("Failed to parse host details. json: %v\n", err)
	}

	return hostDetails, nil
}

func LoadDetailsJson(hostPath string) ([]byte, error) {
	detailsFilePath := filepath.Join(hostPath, "details.json")
	jsonText, err := os.ReadFile(detailsFilePath)
	if err != nil {
		return nil, err
	}

	return jsonText, nil
}

func Load(projectDir, hostID string) (Host, error) {
	hostPath, err := GetHostPath(projectDir, hostID)
	if err != nil {
		return Host{}, err
	}

	return LoadDetails(hostPath)
}

func Save(projectDir, hostID string, hostData Host) error {
	hostPath, err := GetHostPath(projectDir, hostID)
	if err != nil {
		return err
	}

	detailsFilePath := filepath.Join(hostPath, "details.json")
	hostJSON, err := json.MarshalIndent(hostData, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(detailsFilePath, hostJSON, 0644); err != nil {
		return err
	}

	return nil
}
