package resolver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidateID enforces restrictions on valid entity IDs.
func ValidateID(id string) error {
	if strings.Contains(id, " ") {
		return fmt.Errorf("ID cannot contain spaces")
	}
	if strings.Contains(id, ",") {
		return fmt.Errorf("ID cannot contain commas")
	}
	if strings.ToLower(id) == "all" {
		return fmt.Errorf("ID cannot be 'all'")
	}
	if strings.HasPrefix(strings.ToLower(id), "tags:") {
		return fmt.Errorf("ID cannot start with 'tags:'")
	}
	return nil
}

// ResolveTargets resolves a query (all, tags:xxx, or list) into a list of valid IDs
func ResolveTargets(projectDir, entityType, query string) ([]string, error) {
	if query == "" {
		return nil, fmt.Errorf("query cannot be empty")
	}

	entityDir := filepath.Join(projectDir, entityType)
	entries, err := os.ReadDir(entityDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var allIDs []string
	for _, e := range entries {
		if e.IsDir() {
			allIDs = append(allIDs, e.Name())
		}
	}

	if strings.ToLower(query) == "all" {
		return allIDs, nil
	}

	if strings.HasPrefix(strings.ToLower(query), "tags:") {
		tagStr := query[5:]
		searchTags := strings.Split(tagStr, ",")
		for i := range searchTags {
			searchTags[i] = strings.ToLower(strings.TrimSpace(searchTags[i]))
		}

		var matchedIDs []string
		for _, id := range allIDs {
			detailsPath := filepath.Join(entityDir, id, "details.json")
			data, err := os.ReadFile(detailsPath)
			if err != nil {
				continue
			}

			// We parse just the tags for both hosts and vulns (they both should have it)
			var obj struct {
				Tags []string `json:"tags"`
			}
			if err := json.Unmarshal(data, &obj); err == nil {
				// OR logic: if any tag matches, it's a match
				matched := false
				for _, t := range obj.Tags {
					tLower := strings.ToLower(strings.TrimSpace(t))
					for _, st := range searchTags {
						if tLower == st {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if matched {
					matchedIDs = append(matchedIDs, id)
				}
			}
		}
		return matchedIDs, nil
	}

	// Comma separated list
	var result []string
	parts := strings.Split(query, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// verify it actually exists
		exists := false
		for _, id := range allIDs {
			if id == p {
				exists = true
				break
			}
		}
		if exists {
			result = append(result, p)
		} else {
			return nil, fmt.Errorf("target not found in %s: %s", entityType, p)
		}
	}
	return result, nil
}
