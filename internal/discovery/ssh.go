package discovery

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

type DiscoveredData struct {
	Platform  string
	OSFamily  string
	OSVersion string
	Hostname  string
}

func DiscoverOverSSH(user, address string) (*DiscoveredData, error) {
	target := address
	if user != "" {
		target = user + "@" + address
	}

	cmdStr := `uname -s; hostname; cat /etc/os-release 2>/dev/null || echo ""`
	
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=5", target, cmdStr)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("ssh discovery failed (is key auth configured for %s?): %w", target, err)
	}

	lines := strings.Split(out.String(), "\n")
	if len(lines) < 2 {
		return nil, fmt.Errorf("unexpected output from ssh")
	}

	data := &DiscoveredData{}
	
	// line 0: uname -s
	data.Platform = strings.ToLower(strings.TrimSpace(lines[0]))
	
	// line 1: hostname
	data.Hostname = strings.TrimSpace(lines[1])

	// parse /etc/os-release
	for _, line := range lines[2:] {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			data.OSFamily = strings.Trim(strings.TrimPrefix(line, "ID="), "\"'")
		}
		if strings.HasPrefix(line, "VERSION_ID=") {
			data.OSVersion = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), "\"'")
		}
	}

	return data, nil
}
