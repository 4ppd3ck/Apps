package wtower

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxTabLabelLen   = 18
	maxPanelLabelLen = 36
)

var validTabs = map[string]bool{
	"dashboard":  true,
	"network":    true,
	"recon":      true,
	"events":     true,
	"protection": true,
	"system":     true,
	"heatmaps":   true,
	"report":     true,
}

var validPanelTabs = map[string]bool{
	"dashboard":  true,
	"network":    true,
	"recon":      true,
	"events":     true,
	"protection": true,
	"system":     true,
	"heatmaps":   true,
}

func validAnyPanelID(id string) bool {
	if _, ok := tableVisibilityDefaults[id]; ok {
		return true
	}
	return validReportPanel(id)
}

func sanitizeUILabel(raw string, maxLen int) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "", fmt.Errorf("label cannot be empty")
	}
	if utf8.RuneCountInString(s) > maxLen {
		return "", fmt.Errorf("label exceeds %d characters", maxLen)
	}
	return s, nil
}

func uiPrefsResponse(cfg *Config) map[string]any {
	tabNames := map[string]any{}
	panelNames := map[string]any{}
	panelTabs := map[string]any{}
	tabOrder := []string{}
	hiddenTabs := map[string]any{}

	if cfg != nil {
		if raw, ok := cfg.Get("ui_prefs"); ok {
			if m, ok := raw.(map[string]any); ok {
				if tn, ok := m["tab_names"].(map[string]any); ok {
					for k, v := range tn {
						if validTabs[k] {
							if s, ok := v.(string); ok {
								if clean, err := sanitizeUILabel(s, maxTabLabelLen); err == nil {
									tabNames[k] = clean
								}
							}
						}
					}
				}
				if pn, ok := m["panel_names"].(map[string]any); ok {
					for k, v := range pn {
						if validAnyPanelID(k) {
							if s, ok := v.(string); ok {
								if clean, err := sanitizeUILabel(s, maxPanelLabelLen); err == nil {
									panelNames[k] = clean
								}
							}
						}
					}
				}
				if pt, ok := m["panel_tabs"].(map[string]any); ok {
					for k, v := range pt {
						if _, ok := tableVisibilityDefaults[k]; ok {
							if tab, ok := v.(string); ok && validPanelTabs[tab] {
								panelTabs[k] = tab
							}
						}
					}
				}
				if to, ok := m["tab_order"].([]any); ok {
					seen := map[string]bool{}
					for _, item := range to {
						if t, ok := item.(string); ok && validTabs[t] && t != "settings" && !seen[t] {
							seen[t] = true
							tabOrder = append(tabOrder, t)
						}
					}
				} else if to, ok := m["tab_order"].([]string); ok {
					seen := map[string]bool{}
					for _, t := range to {
						if validTabs[t] && t != "settings" && !seen[t] {
							seen[t] = true
							tabOrder = append(tabOrder, t)
						}
					}
				}
				if ht, ok := m["hidden_tabs"].(map[string]any); ok {
					for k, v := range ht {
						if validTabs[k] && k != "settings" {
							if b, ok := v.(bool); ok && b {
								hiddenTabs[k] = true
							}
						}
					}
				}
			}
		}
	}

	hasCustomDefault := false
	var customDefault any
	if cfg != nil {
		if cd, ok := cfg.Get("custom_default"); ok && cd != nil {
			hasCustomDefault = true
			customDefault = cd
		}
	}

	return map[string]any{
		"prefs": map[string]any{
			"tab_names":   tabNames,
			"panel_names": panelNames,
			"panel_tabs":  panelTabs,
			"tab_order":   tabOrder,
			"hidden_tabs": hiddenTabs,
		},
		"has_custom_default": hasCustomDefault,
		"custom_default":     customDefault,
		"limits": map[string]int{
			"tab_name_max":   maxTabLabelLen,
			"panel_name_max": maxPanelLabelLen,
		},
	}
}

func saveUIPrefs(cfg *Config, body map[string]any) (map[string]any, error) {
	if reset, _ := body["reset"].(bool); reset {
		if err := cfg.Update(func(data map[string]any) {
			delete(data, "ui_prefs")
			delete(data, "custom_default")
		}); err != nil {
			return nil, err
		}
		return uiPrefsResponse(cfg), nil
	}
	if saveDef, _ := body["save_default"].(bool); saveDef {
		if err := cfg.Update(func(data map[string]any) {
			snap := map[string]any{}
			if dl, ok := data["dashboard_layout"]; ok {
				snap["dashboard_layout"] = dl
			}
			if up, ok := data["ui_prefs"]; ok {
				snap["ui_prefs"] = up
			}
			if tv, ok := data["table_visibility"]; ok {
				snap["table_visibility"] = tv
			}
			data["custom_default"] = snap
		}); err != nil {
			return nil, err
		}
		return uiPrefsResponse(cfg), nil
	}
	rawPrefs, ok := body["prefs"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("prefs object required")
	}

	tabNames := map[string]any{}
	if tn, ok := rawPrefs["tab_names"].(map[string]any); ok {
		for k, v := range tn {
			if !validTabs[k] {
				continue
			}
			s, _ := v.(string)
			if strings.TrimSpace(s) == "" {
				continue
			}
			clean, err := sanitizeUILabel(s, maxTabLabelLen)
			if err != nil {
				return nil, fmt.Errorf("tab %q: %w", k, err)
			}
			tabNames[k] = clean
		}
	}

	panelNames := map[string]any{}
	if pn, ok := rawPrefs["panel_names"].(map[string]any); ok {
		for k, v := range pn {
			if !validAnyPanelID(k) {
				continue
			}
			s, _ := v.(string)
			if strings.TrimSpace(s) == "" {
				continue
			}
			clean, err := sanitizeUILabel(s, maxPanelLabelLen)
			if err != nil {
				return nil, fmt.Errorf("table %q: %w", k, err)
			}
			panelNames[k] = clean
		}
	}

	panelTabs := map[string]any{}
	if pt, ok := rawPrefs["panel_tabs"].(map[string]any); ok {
		for k, v := range pt {
			if _, ok := tableVisibilityDefaults[k]; !ok {
				continue
			}
			tab, _ := v.(string)
			if !validPanelTabs[tab] {
				return nil, fmt.Errorf("invalid target tab %q for %q", tab, k)
			}
			panelTabs[k] = tab
		}
	}

	tabOrder := []any{}
	if to, ok := rawPrefs["tab_order"].([]any); ok {
		seen := map[string]bool{}
		for _, item := range to {
			t, _ := item.(string)
			if validTabs[t] && t != "settings" && !seen[t] {
				seen[t] = true
				tabOrder = append(tabOrder, t)
			}
		}
	}

	hiddenTabs := map[string]any{}
	if ht, ok := rawPrefs["hidden_tabs"].(map[string]any); ok {
		for k, v := range ht {
			if validTabs[k] && k != "settings" {
				if b, ok := v.(bool); ok && b {
					hiddenTabs[k] = true
				}
			}
		}
	}

	if err := cfg.Update(func(data map[string]any) {
		data["ui_prefs"] = map[string]any{
			"tab_names":   tabNames,
			"panel_names": panelNames,
			"panel_tabs":  panelTabs,
			"tab_order":   tabOrder,
			"hidden_tabs": hiddenTabs,
		}
	}); err != nil {
		return nil, err
	}
	return uiPrefsResponse(cfg), nil
}
