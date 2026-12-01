package mcp

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/calbebop/batesian/internal/attack"
)

const (
	maxEventPages = 4
	maxEventItems = 16
)

func (e *ExtensionConsistencyExecutor) checkEvents(ctx context.Context, client *attack.HTTPClient,
	session mcpSession) ([]attack.Finding, bool, error) {
	var findings []attack.Finding
	var incomplete []error
	seenCursors := map[string]bool{}
	cursor := ""
	checked := false
	itemsChecked := 0
	for page := 0; page < maxEventPages; page++ {
		params := map[string]interface{}{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		list, err := extensionCall(ctx, client, session, 300+page, "events/list", params, true)
		if err != nil {
			return findings, checked, errors.Join(append(incomplete, err)...)
		}
		if next, ok := list["nextCursor"].(string); ok && next != "" && seenCursors[next] {
			incomplete = append(incomplete, fmt.Errorf("%w: Events listing repeated a page cursor", attack.ErrInconclusive))
			return findings, checked, errors.Join(incomplete...)
		}
		items, ok := list["events"].([]interface{})
		if !ok {
			repeat, repeatErr := extensionCall(ctx, client, session, 400+page, "events/list", params, true)
			if repeatErr == nil {
				if _, present := repeat["events"].([]interface{}); !present {
					finding := e.finding(session.Endpoint, "low", "MCP Events listing omits its events array",
						"The server advertises Events, but repeated events/list results omit the required events array.",
						fmt.Sprintf("events/list page %d: required events array missing; event data omitted", page+1))
					finding.FingerprintKey = "events:list:missing-events"
					findings = append(findings, finding)
					checked = true
					return findings, checked, errors.Join(incomplete...)
				}
			}
			incomplete = append(incomplete, fmt.Errorf("%w: events/list omitted its events array or changed during verification", attack.ErrInconclusive))
			return findings, checked, errors.Join(incomplete...)
		}
		checked = true
		issues := make(map[int]string)
		entryCapReached := false
		for index, value := range items {
			if itemsChecked == maxEventItems {
				entryCapReached = true
				break
			}
			itemsChecked++
			issue := eventDescriptorIssue(value)
			if issue != "" {
				issues[index] = issue
			}
		}
		if len(issues) > 0 {
			repeat, repeatErr := extensionCall(ctx, client, session, 400+page, "events/list", params, true)
			repeated, ok := repeat["events"].([]interface{})
			if repeatErr != nil || !ok || len(repeated) != len(items) {
				incomplete = append(incomplete, fmt.Errorf("%w: Events listing changed during verification", attack.ErrInconclusive))
			} else {
				for index, issue := range issues {
					if !reflect.DeepEqual(items[index], repeated[index]) {
						incomplete = append(incomplete, fmt.Errorf("%w: Events entry changed during verification", attack.ErrInconclusive))
						continue
					}
					finding := e.finding(session.Endpoint, "low", "MCP Events listing contains an invalid descriptor",
						"The server advertises Events, but repeated events/list responses contain a descriptor that does not match the extension's required fields.",
						fmt.Sprintf("events/list page %d, entry %d: %s; event name and schemas omitted", page+1, index+1, issue))
					finding.FingerprintKey = fmt.Sprintf("events:list:%d:%d:%s", page+1, index+1, issue)
					findings = append(findings, finding)
				}
			}
		}
		if entryCapReached {
			incomplete = append(incomplete, fmt.Errorf("%w: Events listing exceeded the entry cap", attack.ErrInconclusive))
			return findings, checked, errors.Join(incomplete...)
		}
		next, present := list["nextCursor"]
		if !present {
			return findings, checked, errors.Join(incomplete...)
		}
		value, ok := next.(string)
		if !ok {
			incomplete = append(incomplete, fmt.Errorf("%w: Events listing returned an invalid page cursor", attack.ErrInconclusive))
			return findings, checked, errors.Join(incomplete...)
		}
		if value == "" {
			return findings, checked, errors.Join(incomplete...)
		}
		seenCursors[value] = true
		cursor = value
	}
	incomplete = append(incomplete, fmt.Errorf("%w: Events listing exceeded the page cap", attack.ErrInconclusive))
	return findings, checked, errors.Join(incomplete...)
}

func eventSettingsIssue(value interface{}) string {
	settings, ok := value.(map[string]interface{})
	if !ok {
		return "settings are not an object"
	}
	if listChanged, present := settings["listChanged"]; present {
		if _, ok := listChanged.(bool); !ok {
			return "listChanged is not a boolean"
		}
	}
	return ""
}

func eventDescriptorIssue(value interface{}) string {
	entry, ok := value.(map[string]interface{})
	if !ok {
		return "descriptor is not an object"
	}
	if name, ok := entry["name"].(string); !ok || name == "" {
		return "name is missing"
	}
	for _, field := range []string{"inputSchema", "payloadSchema"} {
		switch entry[field].(type) {
		case map[string]interface{}, bool:
		default:
			return field + " is not a JSON Schema"
		}
	}
	delivery, ok := entry["delivery"].([]interface{})
	if !ok || len(delivery) == 0 {
		return "delivery modes are missing"
	}
	seen := map[string]bool{}
	for _, value := range delivery {
		mode, ok := value.(string)
		if !ok || mode != "poll" && mode != "push" && mode != "webhook" || seen[mode] {
			return "delivery modes are invalid"
		}
		seen[mode] = true
	}
	return ""
}
