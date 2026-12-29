package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type dayCount struct {
	Day  string `json:"day"`
	Used int    `json:"used"`
}

// Quota counts tokens against a provider's daily free allowance. It is saved, so
// a restart does not reset it.
type Quota struct {
	mu    sync.Mutex
	path  string
	used  map[string]dayCount // by provider, or provider#key when rotating
	dirty bool
}

func LoadQuota(dir string) *Quota {
	q := &Quota{path: filepath.Join(dir, "quota.json"), used: map[string]dayCount{}}
	if b, err := os.ReadFile(q.path); err == nil {
		if err := json.Unmarshal(b, &q.used); err != nil {
			slog.Warn("quota counts unreadable; starting again", "err", err)
		}
	}
	return q
}

func today() string { return time.Now().UTC().Format(time.DateOnly) }

func (q *Quota) Used(provider string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if c := q.used[provider]; c.Day == today() {
		return c.Used
	}
	return 0
}

func (q *Quota) add(provider string, n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	c := q.used[provider]
	if c.Day != today() {
		c = dayCount{Day: today()}
	}
	c.Used = max(c.Used+n, 0)
	q.used[provider], q.dirty = c, true
}

// Reserve counts a request before it is sent, so parallel requests cannot all
// slip under the limit. The result settles it with the real number.
func (q *Quota) Reserve(p *Provider, account string, estimate int) (settle func(actual int)) {
	if p.dailyTokens <= 0 {
		return func(int) {}
	}
	q.add(account, estimate)
	day := today()
	var once sync.Once
	return func(actual int) {
		first := false
		once.Do(func() { first = true })
		if first && day == today() {
			q.add(account, actual-estimate)
		}
	}
}

// Left reports whether a request of this size still fits today.
func (q *Quota) Left(p *Provider, account string, estimate int) bool {
	return p.dailyTokens <= 0 || q.Used(account)+estimate <= p.dailyTokens
}

// Exhaust marks today's allowance as used, when the provider says so.
func (q *Quota) Exhaust(p *Provider, account string) {
	if p.dailyTokens > 0 {
		q.add(account, max(p.dailyTokens-q.Used(account), 0))
	}
}

func (q *Quota) Flush() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.dirty {
		return
	}
	if err := writeJSONFile(q.path, q.used); err != nil {
		slog.Error("cannot save quota counts", "err", err)
		return
	}
	q.dirty = false
}
