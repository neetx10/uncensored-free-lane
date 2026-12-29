// Everything specific to a provider is in this file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	uncensoredLabs = "uncensoredlabs"
	inferway       = "inferway"

	// Inferway states 1.5M "token-equivalents" a day but not how they are
	// counted. Output is weighted by its price ratio, and a margin is kept.
	inferwayDailyTokens = 1_400_000
	inferwayOutputCost  = 6
)

type FreeTier struct {
	RPM         int `json:"rpm"`
	Concurrency int `json:"concurrency"`
	MaxContext  int `json:"max_context_tokens"`
	MaxOutput   int `json:"max_output_tokens"`
}

type Model struct {
	ID             string    `json:"id"`
	Provider       string    `json:"-"`
	OwnedBy        string    `json:"owned_by"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	Classification string    `json:"classification"`
	Capabilities   []string  `json:"capabilities"`
	Free           *FreeTier `json:"free_tier"`
}

// Provider describes one service and holds its current free models.
type Provider struct {
	ID, Name, base string
	suffix         string // added to a model ID to force the free tier
	tierHeader     string // if set, a reply must carry this header with "free"
	keyPath        string // a free request that checks an API key
	rejected       []int  // statuses from keyPath that mean the key is bad
	rpm, conc      int    // limits for the whole account
	dailyTokens    int    // 0 means no daily limit
	outputCost     int    // weight of an output token against the daily limit
	fixed          []Model

	mu   sync.RWMutex
	free []Model // replaced, never modified
}

// Catalog is the set of providers and one shared HTTP client.
type Catalog struct {
	client *http.Client
	list   []*Provider

	mu      sync.RWMutex
	updated time.Time
}

func newHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns, t.MaxIdleConnsPerHost, t.IdleConnTimeout = 8, 4, 60*time.Second
	t.ReadBufferSize, t.WriteBufferSize = 4<<10, 4<<10
	return &http.Client{
		Transport: t,
		// Never carry an API key or prompts to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func NewCatalog(cfg Config) *Catalog {
	return &Catalog{client: newHTTPClient(), list: []*Provider{
		{
			ID: uncensoredLabs, Name: "UncensoredLabs", base: cfg.UncensoredLabsURL,
			suffix: ":free", tierHeader: "X-Ul-Tier",
			keyPath: "/key", rejected: []int{401, 403},
			rpm: 10, conc: 2,
		},
		{
			// Its API does not say which models are free, so they are listed here.
			// The docs give this one as the only free text model.
			ID: inferway, Name: "Inferway", base: cfg.InferwayURL,
			// The model list is public, but refuses a wrong key. (/usage is part of
			// the console API and refuses API keys that work.)
			keyPath: "/models", rejected: []int{401},
			rpm: 60, conc: 4,
			dailyTokens: cfg.InferwayDailyTokens, outputCost: inferwayOutputCost,
			fixed: []Model{{
				ID: "qwen/qwen4-35b-a3b-uncensored", Provider: inferway, OwnedBy: "Qwen",
				Name: "Qwen4 35B A3B Uncensored", Classification: "uncensored",
				Capabilities: []string{"text", "streaming", "tools", "images"},
				Free:         &FreeTier{RPM: 60, Concurrency: 4, MaxContext: 500_000, MaxOutput: 65_536},
			}},
		},
	}}
}

func (c *Catalog) Get(id string) *Provider {
	i := slices.IndexFunc(c.list, func(p *Provider) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return c.list[i]
}

// Free returns every model that currently offers free access.
func (c *Catalog) Free() (all []Model, updated time.Time) {
	for _, p := range c.list {
		p.mu.RLock()
		all = append(all, p.free...)
		p.mu.RUnlock()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return all, c.updated
}

// Refresh reads the public model lists, which needs no key and costs no
// requests. It reports which free models appeared and disappeared.
func (c *Catalog) Refresh(ctx context.Context) (added, removed []string, err error) {
	var errs []error
	for _, p := range c.list {
		free, err := p.load(ctx, c.client)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name, err)) // keep its last list
			continue
		}
		has := func(list []Model, id string) bool {
			return slices.ContainsFunc(list, func(m Model) bool { return m.ID == id })
		}
		c.mu.RLock()
		first := c.updated.IsZero()
		c.mu.RUnlock()
		p.mu.Lock()
		for _, m := range free {
			if !first && !has(p.free, m.ID) {
				added = append(added, m.ID)
			}
		}
		for _, m := range p.free {
			if !has(free, m.ID) {
				removed = append(removed, m.ID)
			}
		}
		p.free = free
		p.mu.Unlock()
	}
	if len(errs) < len(c.list) {
		c.mu.Lock()
		c.updated = time.Now()
		c.mu.Unlock()
	}
	return added, removed, errors.Join(errs...)
}

func (p *Provider) load(ctx context.Context, client *http.Client) ([]Model, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/models", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("model list returned %s", resp.Status)
	}
	var list struct {
		Data []Model `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list); err != nil {
		return nil, err
	}
	if len(list.Data) == 0 {
		return nil, errors.New("model list was empty")
	}
	if p.fixed != nil {
		// Offer the listed models only while the provider still publishes them.
		var out []Model
		for _, m := range p.fixed {
			if slices.ContainsFunc(list.Data, func(l Model) bool { return l.ID == m.ID }) {
				out = append(out, m)
			}
		}
		return out, nil
	}
	out := slices.DeleteFunc(list.Data, func(m Model) bool {
		return m.Free == nil || (m.Status != "" && m.Status != "available") || !nameOK(m.ID) ||
			strings.EqualFold(m.Classification, "standard") // uncensored or abliterated only
	})
	for i := range out {
		out[i].Provider = p.ID
	}
	return slices.Clip(out), nil
}

// Model IDs end up in logs and page text, so only plain ones are accepted.
func nameOK(id string) bool {
	if id == "" || len(id) > 100 {
		return false
	}
	for _, c := range id {
		if !(c == '-' || c == '.' || c == '_' || c == '/' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// CheckKey asks a provider whether a key is valid. It is free and runs no model.
func (c *Catalog) CheckKey(ctx context.Context, p *Provider, key string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+p.keyPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil // cannot check now; a bad key will show up on first use
	}
	defer resp.Body.Close()
	if slices.Contains(p.rejected, resp.StatusCode) {
		return errors.New("the provider rejected this key")
	}
	return nil
}
