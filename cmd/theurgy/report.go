package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"theurgy/internal/resolver"
	"theurgy/internal/state"

	"github.com/spf13/cobra"
)

var reportHost string
var reportVuln string

type logEntry struct {
	Timestamp     string `json:"timestamp"`
	Action        string `json:"action"`
	Vulnerability string `json:"vulnerability"`
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Render human-readable markdown reports from state and log files",
	RunE: func(cmd *cobra.Command, args []string) error {
		if reportHost == "" && reportVuln == "" {
			return generateGlobalReport()
		}

		if reportHost != "" {
			hostIDs, err := resolver.ResolveTargets(projectDir, "hosts", reportHost)
			if err != nil {
				return err
			}
			if len(hostIDs) == 0 {
				return fmt.Errorf("no hosts found matching target: %s", reportHost)
			}

			for _, hid := range hostIDs {
				if err := generateHostReport(hid); err != nil {
					return err
				}
			}
		}

		if reportVuln != "" {
			vulnIDs, err := resolver.ResolveTargets(projectDir, "vulnerabilities", reportVuln)
			if err != nil {
				return err
			}
			if len(vulnIDs) == 0 {
				return fmt.Errorf("no vulnerabilities found matching target: %s", reportVuln)
			}

			for _, vid := range vulnIDs {
				if err := generateVulnReport(vid); err != nil {
					return err
				}
			}
		}

		return nil
	},
}

func generateGlobalReport() error {
	hostsDir := filepath.Join(projectDir, "hosts")
	entries, err := os.ReadDir(hostsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no hosts directory found in project. Have you added any hosts?")
		}
		return fmt.Errorf("failed to read hosts directory: %w", err)
	}

	var allStates []state.HostPatchState
	hostLogs := make(map[string][]logEntry)

	totalHosts := 0
	vulnStats := make(map[string]map[string]int)

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		hostID := e.Name()
		totalHosts++

		statePath := filepath.Join(hostsDir, hostID, "patch-state.json")
		stateData, err := os.ReadFile(statePath)
		if err == nil {
			var ps state.HostPatchState
			if err := json.Unmarshal(stateData, &ps); err == nil {
				allStates = append(allStates, ps)
				for vID, vState := range ps.Vulnerabilities {
					if vulnStats[vID] == nil {
						vulnStats[vID] = make(map[string]int)
					}
					s := strings.TrimSpace(vState.State)
					vulnStats[vID][s]++
				}
			}
		}

		logPath := filepath.Join(hostsDir, hostID, "patch-log.jsonl")
		f, err := os.Open(logPath)
		if err == nil {
			scanner := bufio.NewScanner(f)
			var logs []logEntry
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" {
					continue
				}
				var le logEntry
				if err := json.Unmarshal([]byte(line), &le); err == nil {
					le.Action = strings.TrimSpace(le.Action)
					logs = append(logs, le)
				}
			}
			f.Close()
			if len(logs) > 10 {
				logs = logs[len(logs)-10:]
			}
			hostLogs[hostID] = logs
		}
	}

	var report strings.Builder

	report.WriteString("# Theurgy Vulnerability Report\n")
	report.WriteString(fmt.Sprintf("Generated on: **%s**\n\n", time.Now().Format(time.RFC1123)))

	report.WriteString("## Executive Summary\n")
	report.WriteString(fmt.Sprintf("- **Total Hosts Tracked:** %d\n", totalHosts))

	report.WriteString("\n## Coverage & Fleet State\n")
	if len(vulnStats) == 0 {
		report.WriteString("> No vulnerabilities have been tracked yet.\n\n")
	} else {
		for vID, stats := range vulnStats {
			report.WriteString(fmt.Sprintf("### Vulnerability: `%s`\n", vID))
			for s, count := range stats {
				marker := "⚪"
				if strings.Contains(strings.ToLower(s), "vulnerable") {
					marker = "🔴"
				} else if strings.Contains(strings.ToLower(s), "remediated") {
					marker = "🟡"
				} else if strings.Contains(strings.ToLower(s), "verified") {
					marker = "🟢"
				} else if strings.Contains(strings.ToLower(s), "rollback") || strings.Contains(strings.ToLower(s), "rolled_back") {
					marker = "🟣"
				}
				report.WriteString(fmt.Sprintf("- %s **%s**: %d host(s)\n", marker, s, count))
			}
			report.WriteString("\n")
		}
	}

	report.WriteString("## Detailed Host Insight\n\n")
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		hostID := e.Name()
		report.WriteString(fmt.Sprintf("### %s\n", hostID))

		var ps *state.HostPatchState
		for _, s := range allStates {
			if s.HostID == hostID {
				ps = &s
				break
			}
		}

		if ps != nil && len(ps.Vulnerabilities) > 0 {
			report.WriteString("#### Current Posture\n")
			report.WriteString("| CVE / Vuln | Current State | Last Checked | Remediated At | Verified At |\n")
			report.WriteString("|---|---|---|---|---|\n")
			for vID, vState := range ps.Vulnerabilities {
				rem := vState.RemediatedAt
				if rem == "" {
					rem = "-"
				}
				ver := vState.VerifiedAt
				if ver == "" {
					ver = "-"
				}
				chk := vState.LastCheckedAt
				if chk == "" {
					chk = "-"
				}
				report.WriteString(fmt.Sprintf("| **%s** | `%s` | %s | %s | %s |\n", vID, strings.TrimSpace(vState.State), chk, rem, ver))
			}
			report.WriteString("\n")
		} else {
			report.WriteString("> No vulnerability posture recorded for this host.\n\n")
		}

		logs := hostLogs[hostID]
		if len(logs) > 0 {
			report.WriteString("#### Recent Activity (Last 10)\n")
			for _, l := range logs {
				report.WriteString(fmt.Sprintf("- `[%s]` %s: **%s**\n", l.Timestamp, l.Vulnerability, l.Action))
			}
			report.WriteString("\n")
		} else {
			report.WriteString("> No execution logs found.\n\n")
		}

		report.WriteString("---\n\n")
	}

	fmt.Println(report.String())

	reportsDir := filepath.Join(projectDir, "reports")
	if err := os.MkdirAll(reportsDir, 0755); err == nil {
		outPath := filepath.Join(reportsDir, "latest_report.md")
		os.WriteFile(outPath, []byte(report.String()), 0644)
		fmt.Printf("\nMarkdown report saved to: %s\n", outPath)
	}

	return nil
}

func generateHostReport(hostID string) error {
	hostDir := filepath.Join(projectDir, "hosts", hostID)
	if _, err := os.Stat(hostDir); os.IsNotExist(err) {
		return fmt.Errorf("host directory not found: %s", hostDir)
	}

	reportDir := filepath.Join(projectDir, "reports", "hosts", hostID)
	if err := os.MkdirAll(reportDir, 0755); err != nil {
		return fmt.Errorf("failed to create report directory: %w", err)
	}
	fmt.Printf("Generating reports for host: %s\n", hostID)

	// 1. details.md
	detailsPath := filepath.Join(hostDir, "details.json")
	if data, err := os.ReadFile(detailsPath); err == nil {
		var details map[string]interface{}
		if json.Unmarshal(data, &details) == nil {
			var md strings.Builder
			md.WriteString(fmt.Sprintf("# Host Details: %s\n\n", hostID))
			md.WriteString(fmt.Sprintf("*Report generated on: %s*\n\n", time.Now().Format(time.RFC1123)))
			for k, v := range details {
				md.WriteString(fmt.Sprintf("- **%s**: %v\n", k, v))
			}
			os.WriteFile(filepath.Join(reportDir, "details.md"), []byte(md.String()), 0644)
		}
	}

	// 2. patchstate.md
	statePath := filepath.Join(hostDir, "patch-state.json")
	if data, err := os.ReadFile(statePath); err == nil {
		var ps state.HostPatchState
		if json.Unmarshal(data, &ps) == nil {
			var md strings.Builder
			md.WriteString(fmt.Sprintf("# Patch State: %s\n\n", hostID))
			md.WriteString(fmt.Sprintf("*Report generated on: %s*\n\n", time.Now().Format(time.RFC1123)))
			md.WriteString("| Vulnerability | State | Last Checked | Remediated | Verified | Rolled Back |\n")
			md.WriteString("|---|---|---|---|---|---|\n")
			for vID, vState := range ps.Vulnerabilities {
				md.WriteString(fmt.Sprintf("| **%s** | `%s` | %s | %s | %s | %s |\n",
					vID, strings.TrimSpace(vState.State),
					defaultStr(vState.LastCheckedAt, "-"),
					defaultStr(vState.RemediatedAt, "-"),
					defaultStr(vState.VerifiedAt, "-"),
					defaultStr(vState.RolledBackAt, "-")))
			}
			os.WriteFile(filepath.Join(reportDir, "patchstate.md"), []byte(md.String()), 0644)
		}
	}

	// 3. patchlog.md
	logPath := filepath.Join(hostDir, "patch-log.jsonl")
	if f, err := os.Open(logPath); err == nil {
		scanner := bufio.NewScanner(f)
		var md strings.Builder
		md.WriteString(fmt.Sprintf("# Patch Log: %s\n\n", hostID))
		md.WriteString(fmt.Sprintf("*Report generated on: %s*\n\n", time.Now().Format(time.RFC1123)))
		md.WriteString("| Timestamp | Vulnerability | Action |\n")
		md.WriteString("|---|---|---|\n")

		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var le logEntry
			if json.Unmarshal([]byte(line), &le) == nil {
				md.WriteString(fmt.Sprintf("| %s | %s | **%s** |\n", le.Timestamp, le.Vulnerability, strings.TrimSpace(le.Action)))
			}
		}
		f.Close()
		os.WriteFile(filepath.Join(reportDir, "patchlog.md"), []byte(md.String()), 0644)
	}

	fmt.Printf("Reports generated in: %s\n", reportDir)
	return nil
}

func generateVulnReport(vulnID string) error {
	vulnDir := filepath.Join(projectDir, "vulnerabilities", vulnID)
	if _, err := os.Stat(vulnDir); os.IsNotExist(err) {
		return fmt.Errorf("vulnerability directory not found: %s", vulnDir)
	}

	reportDir := filepath.Join(projectDir, "reports", "vulnerabilities", vulnID)
	if err := os.MkdirAll(reportDir, 0755); err != nil {
		return fmt.Errorf("failed to create report directory: %w", err)
	}
	fmt.Printf("Generating reports for vulnerability: %s\n", vulnID)

	// 1. details.md
	detailsPath := filepath.Join(vulnDir, "details.json")
	if data, err := os.ReadFile(detailsPath); err == nil {
		var details map[string]interface{}
		if json.Unmarshal(data, &details) == nil {
			var md strings.Builder
			md.WriteString(fmt.Sprintf("# Vulnerability Details: %s\n\n", vulnID))
			md.WriteString(fmt.Sprintf("*Report generated on: %s*\n\n", time.Now().Format(time.RFC1123)))
			for k, v := range details {
				md.WriteString(fmt.Sprintf("- **%s**: %v\n", k, v))
			}
			os.WriteFile(filepath.Join(reportDir, "details.md"), []byte(md.String()), 0644)
		}
	}

	// 2. patch-state.md
	hostsDir := filepath.Join(projectDir, "hosts")
	entries, _ := os.ReadDir(hostsDir)

	stateCount := make(map[string]int)
	hostStates := make(map[string][]string) // State -> List of hosts

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		hostID := e.Name()
		statePath := filepath.Join(hostsDir, hostID, "patch-state.json")
		stateData, err := os.ReadFile(statePath)
		if err == nil {
			var ps state.HostPatchState
			if json.Unmarshal(stateData, &ps) == nil {
				if vState, exists := ps.Vulnerabilities[vulnID]; exists {
					s := strings.TrimSpace(vState.State)
					stateCount[s]++
					hostStates[s] = append(hostStates[s], hostID)
				}
			}
		}
	}

	var md strings.Builder
	md.WriteString(fmt.Sprintf("# Vulnerability Posture: %s\n\n", vulnID))
	md.WriteString(fmt.Sprintf("*Report generated on: %s*\n\n", time.Now().Format(time.RFC1123)))

	md.WriteString("## Aggregate Status\n")
	if len(stateCount) == 0 {
		md.WriteString("> No hosts have been scanned for this vulnerability.\n\n")
	} else {
		for s, count := range stateCount {
			md.WriteString(fmt.Sprintf("- **%s**: %d host(s)\n", s, count))
		}

		md.WriteString("\n## Host Breakdown\n")
		for s, hosts := range hostStates {
			md.WriteString(fmt.Sprintf("### %s\n", s))
			for _, h := range hosts {
				md.WriteString(fmt.Sprintf("- `%s`\n", h))
			}
			md.WriteString("\n")
		}
	}

	os.WriteFile(filepath.Join(reportDir, "patch-state.md"), []byte(md.String()), 0644)
	fmt.Printf("Reports generated in: %s\n", reportDir)

	return nil
}

func defaultStr(val, def string) string {
	if val == "" {
		return def
	}
	return val
}

func init() {
	reportCmd.Flags().StringVar(&reportHost, "host", "", "Target host ID")
	reportCmd.Flags().StringVar(&reportVuln, "vuln", "", "Target vulnerability ID")
	rootCmd.AddCommand(reportCmd)
}
