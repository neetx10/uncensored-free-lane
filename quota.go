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

func today() string { return dayFor(0) }

func dayFor(resetHourUTC int) string {
	return time.Now().UTC().Add(-time.Duration(resetHourUTC) * time.Hour).Format(time.DateOnly)
}

func nextReset(resetHourUTC int) time.Time {
	now := time.Now().UTC()
	d := time.Date(now.Year(), now.Month(), now.Day(), resetHourUTC, 0, 0, 0, time.UTC)
	if !d.After(now) {
		d = d.Add(24 * time.Hour)
	}
	return d
}

// reqQuotaKey names a daily request counter inside the existing quota.json map
// so existing saved files stay compatible.
func reqQuotaKey(p *Provider, model, keyID string) string {
	if p.sharedDaily {
		return "req:" + p.ID
	}
	if p.perModelDaily {
		return "req:" + scoped(model, keyID)
	}
	return "req:" + scoped(p.ID, keyID)
}

func (q *Quota) Used(provider string) int {
	return q.UsedDay(provider, 0)
}

func (q *Quota) UsedDay(key string, resetHourUTC int) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if c := q.used[key]; c.Day == dayFor(resetHourUTC) {
		return c.Used
	}
	return 0
}

func (q *Quota) UsedReqs(p *Provider, model, keyID string) int {
	if p.dailyReqs <= 0 {
		return 0
	}
	return q.UsedDay(reqQuotaKey(p, model, keyID), p.resetHourUTC)
}

func (q *Quota) add(provider string, n int) {
	q.addDay(provider, 0, n)
}

func (q *Quota) addDay(key string, resetHourUTC, n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	day := dayFor(resetHourUTC)
	c := q.used[key]
	if c.Day != day {
		c = dayCount{Day: day}
	}
	c.Used = max(c.Used+n, 0)
	q.used[key], q.dirty = c, true
}

// Reserve counts a request's tokens before it is sent, so parallel requests
// cannot all slip under the limit. The result settles it with the real number.
func (q *Quota) Reserve(p *Provider, account string, estimate int) (settle func(actual int)) {
	if p.dailyTokens <= 0 {
		return func(int) {}
	}
	q.addDay(account, p.resetHourUTC, estimate)
	day := dayFor(p.resetHourUTC)
	var once sync.Once
	return func(actual int) {
		first := false
		once.Do(func() { first = true })
		if first && day == dayFor(p.resetHourUTC) {
			q.addDay(account, p.resetHourUTC, actual-estimate)
		}
	}
}

// ReserveReq counts one request against a daily request quota before it is
// sent. Calling settle(false) refunds it on refusal or transport failure.
func (q *Quota) ReserveReq(p *Provider, model, keyID string) (settle func(keep bool)) {
	if p.dailyReqs <= 0 {
		return func(bool) {}
	}
	key := reqQuotaKey(p, model, keyID)
	q.addDay(key, p.resetHourUTC, 1)
	day := dayFor(p.resetHourUTC)
	var once sync.Once
	return func(keep bool) {
		if keep {
			return
		}
		first := false
		once.Do(func() { first = true })
		if first && day == dayFor(p.resetHourUTC) {
			q.addDay(key, p.resetHourUTC, -1)
		}
	}
}

// Left reports whether a request of this size still fits today.
func (q *Quota) Left(p *Provider, model, keyID string, estimate int) bool {
	if p.dailyTokens > 0 && q.UsedDay(scoped(p.ID, keyID), p.resetHourUTC)+estimate > p.dailyTokens {
		return false
	}
	if p.dailyReqs > 0 && q.UsedDay(reqQuotaKey(p, model, keyID), p.resetHourUTC)+1 > p.dailyReqs {
		return false
	}
	return true
}

// Exhaust marks today's token allowance as used, when the provider says so.
func (q *Quota) Exhaust(p *Provider, account string) {
	if p.dailyTokens > 0 {
		q.addDay(account, p.resetHourUTC, max(p.dailyTokens-q.UsedDay(account, p.resetHourUTC), 0))
	}
}

// ExhaustReqs marks today's request allowance as used, when the provider says so.
func (q *Quota) ExhaustReqs(p *Provider, model, keyID string) {
	if p.dailyReqs > 0 {
		key := reqQuotaKey(p, model, keyID)
		q.addDay(key, p.resetHourUTC, max(p.dailyReqs-q.UsedDay(key, p.resetHourUTC), 0))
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
