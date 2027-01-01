package main

import (
	"encoding/json"
	"slices"
	"strings"
)

// infronModel reads one entry of Infron's model list and offers it only if it
// costs nothing, keeps no data and is named as uncensored, abliterated or a
// cyber security model. The last still refuses what it takes to be unauthorized,
// so it is labelled as what it is.
// Infron adds and drops models often, so there is no built-in list of them, and
// anything the entry leaves out counts against it.
func infronModel(raw []byte) (Model, bool) {
	var e struct {
		ID            string   `json:"id"`
		Name          string   `json:"display_name"`
		MinPrompt     *float64 `json:"min_prompt_price"`
		MinCompletion *float64 `json:"min_completion_price"`
		Context       int      `json:"context_length"`
		Output        int      `json:"max_output_tokens"`
		Deprecated    bool     `json:"deprecated"`
		DisplayOnly   bool     `json:"is_display_only"`
		Tools         bool     `json:"supports_function_calling"`
		Vision        bool     `json:"supports_vision"`
		Streaming     bool     `json:"supports_streaming"`
		Outputs       []string `json:"output_modalities"`
		Providers     []struct {
			Prompt     *float64 `json:"prompt_price"`
			Completion *float64 `json:"completion_price"`
			CacheRead  float64  `json:"cache_read_price"`
			ZDR        bool     `json:"is_zdr"`
			Collection string   `json:"data_collection_policy"`
		} `json:"providers"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return Model{}, false
	}
	// The same name without ":free" is the paid model.
	base, free := strings.CutSuffix(e.ID, ":free")
	id := infron + "/" + base
	zero := func(price *float64) bool { return price != nil && *price == 0 }
	if !free || !nameOK(id) || e.Deprecated || e.DisplayOnly || e.Context <= 0 || e.Output <= 0 ||
		!zero(e.MinPrompt) || !zero(e.MinCompletion) || !slices.Contains(e.Outputs, "text") || len(e.Providers) == 0 {
		return Model{}, false
	}
	for _, p := range e.Providers {
		if !zero(p.Prompt) || !zero(p.Completion) || p.CacheRead != 0 || !p.ZDR || p.Collection != "deny" {
			return Model{}, false
		}
	}
	owner, name, _ := strings.Cut(base, "/")
	var class string
	switch name = strings.ToLower(name); {
	case strings.Contains(name, "abliterat"):
		class = "abliterated"
	case strings.Contains(name, "uncensored"):
		class = "uncensored"
	case strings.Contains(name, "cyber"):
		class = "cyber"
	default:
		return Model{}, false
	}
	capabilities := []string{"text"}
	for _, c := range []struct {
		has  bool
		name string
	}{{e.Streaming, "streaming"}, {e.Tools, "tools"}, {e.Vision, "images"}} {
		if c.has {
			capabilities = append(capabilities, c.name)
		}
	}
	return Model{
		ID: id, upstreamID: base, Provider: infron, OwnedBy: owner,
		Name:           strings.TrimSuffix(cmpOr(e.Name, base), " (Free)") + " (Infron)",
		Classification: class, Capabilities: capabilities,
		// A small newcomer must not shrink what auto-free advertises.
		small: e.Context < 131_072 || e.Output < 32_768,
		Free:  &FreeTier{RPM: 20, Concurrency: 2, MaxContext: e.Context, MaxOutput: e.Output},
	}, true
}
