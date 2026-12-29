package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

var cooldownSteps = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

type ModelHealth struct {
	Failures  int       `json:"failures"` // in a row
	Until     time.Time `json:"cooldown_until"`
	LastError string    `json:"last_error,omitempty"`
	LastFail  time.Time `json:"last_failure"`
	probing   bool
}

// Health remembers recent failures and keeps each conversation on one model.
type Health struct {
	mu     sync.Mutex
	path   string
	models map[string]*ModelHealth
	dirty  bool
	sticky map[[16]byte]stickyEntry
}

type stickyEntry struct {
	model string
	seen  time.Time
}

const maxSticky, stickyTTL = 500, 2 * time.Hour

func LoadHealth(dir string) *Health {
	h := &Health{path: filepath.Join(dir, "health.json"), models: map[string]*ModelHealth{}, sticky: map[[16]byte]stickyEntry{}}
	if b, err := os.ReadFile(h.path); err == nil {
		if err := json.Unmarshal(b, &h.models); err != nil {
			slog.Warn("model health unreadable; starting again", "err", err)
		}
	}
	return h
}

func (h *Health) get(model string) *ModelHealth {
	m := h.models[model]
	if m == nil {
		m = &ModelHealth{}
		h.models[model] = m
	}
	return m
}

// Order splits models into those to use now, in order, and those cooling down,
// due back soonest first. sticky goes first if it has no recent failure.
func (h *Health) Order(models []string, sticky string) (ready, cooling []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	var probing []string
	for _, id := range models {
		m := h.get(id)
		switch {
		case now.Before(m.Until):
			cooling = append(cooling, id)
		case m.probing:
			probing = append(probing, id) // one test request at a time
		case id == sticky && m.Failures == 0:
			ready = slices.Insert(ready, 0, id)
		default:
			ready = append(ready, id)
		}
	}
	ready = append(ready, probing...)
	slices.SortStableFunc(cooling, func(a, b string) int { return h.models[a].Until.Compare(h.models[b].Until) })
	return ready, cooling
}

// Start marks a request to a recovering model as its test request.
func (h *Health) Start(model string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.get(model); m.Failures > 0 {
		m.probing = true
	}
}

// Abandon ends a test request that says nothing about the model.
func (h *Health) Abandon(model string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.get(model).probing = false
}

func (h *Health) Success(model string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.get(model)
	h.dirty = h.dirty || m.Failures > 0
	m.Failures, m.Until, m.probing = 0, time.Time{}, false
}

// Failure starts a cooldown that grows while failures repeat. A wait time from
// the provider replaces it.
func (h *Health) Failure(model, reason string, providerWait time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.get(model)
	now := time.Now()
	// Requests that were already running do not lengthen the same cooldown.
	if m.probing || now.After(m.Until) {
		m.Failures++
	}
	wait := cooldownSteps[min(max(m.Failures, 1), len(cooldownSteps))-1]
	if providerWait > 0 {
		wait = providerWait
	}
	m.Until, m.LastError, m.LastFail, m.probing = now.Add(wait), reason, now, false
	h.dirty = true
}

func (h *Health) Reset(model string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.models, model)
	h.dirty = true
}

func (h *Health) Snapshot(model string) ModelHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	return *h.get(model)
}

func (h *Health) Sticky(conversation [16]byte) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.sticky[conversation]
	if time.Since(e.seen) > stickyTTL {
		return ""
	}
	return e.model
}

func (h *Health) Stick(conversation [16]byte, model string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.sticky[conversation]; !ok && len(h.sticky) >= maxSticky {
		var oldest [16]byte
		at := time.Now()
		for k, e := range h.sticky {
			if e.seen.Before(at) {
				oldest, at = k, e.seen
			}
		}
		delete(h.sticky, oldest)
	}
	h.sticky[conversation] = stickyEntry{model, time.Now()}
}

func (h *Health) Flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.dirty {
		return
	}
	if err := writeJSONFile(h.path, h.models); err != nil {
		slog.Error("cannot save model health", "err", err)
		return
	}
	h.dirty = false
}
