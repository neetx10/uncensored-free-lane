package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	errQueueFull    = errors.New("the queue is full")
	errQueueTimeout = errors.New("timed out waiting for free-tier capacity")
)

// bucket tracks one requests-per-window and concurrency budget.
type bucket struct {
	rpm, concurrency, inflight int
	starts                     []time.Time
	blockedUntil               time.Time
	proxyBlockedUntil          time.Time // rotating key paused after proxy failure
	limitedUntil               time.Time // a model on a key: resting after "too many"
	account                    string    // the provider, for model buckets
	strikes                    int       // limits hit since a rotating key last answered
	// The provider would run no more than held at once; believed until heldUntil.
	held      int
	heldUntil time.Time
}

func (b *bucket) blocked() time.Time { return later(b.blockedUntil, b.proxyBlockedUntil) }

// ready reports whether a request may start now. If not, wait is the time until
// it might; zero means "when a running request finishes".
func (b *bucket) ready(now time.Time, window time.Duration) (ok bool, wait time.Duration) {
	old := 0
	for old < len(b.starts) && now.Sub(b.starts[old]) >= window {
		old++
	}
	b.starts = slices.Delete(b.starts, 0, old)
	if until := b.blocked(); now.Before(until) {
		wait = until.Sub(now)
	}
	if n := len(b.starts) - b.rpm; n >= 0 {
		wait = max(wait, window-now.Sub(b.starts[n]))
	}
	limit := b.concurrency
	if now.Before(b.heldUntil) {
		limit = min(limit, b.held) // at least 1, so an idle key is still used
	}
	return wait == 0 && b.inflight < limit, wait
}

type waiter struct {
	agent  string
	models []string // in order of preference
	grant  chan string
}

// Limiter holds requests until the free-tier limits allow them. Agents take
// turns, so a busy agent cannot starve the others.
type Limiter struct {
	mu       sync.Mutex
	window   time.Duration
	maxQueue int
	accounts map[string]*bucket // by provider; a model is also held to its account
	models   map[string]*bucket
	queues   map[string][]*waiter // per agent, first in first out
	ring     []string             // agents with waiters, next turn first
	waiting  int
	seq      int            // counts grants
	used     map[string]int // key ID -> the last grant that used it
	timer    *time.Timer
}

func NewLimiter(window time.Duration, maxQueue int) *Limiter {
	return &Limiter{window: window, maxQueue: maxQueue, accounts: map[string]*bucket{},
		models: map[string]*bucket{}, queues: map[string][]*waiter{}, used: map[string]int{}}
}

// SetAccount sets the limits shared by all of a provider's models.
func (l *Limiter) SetAccount(provider string, rpm, concurrency int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.accounts[provider] == nil {
		l.accounts[provider] = &bucket{}
	}
	l.accounts[provider].rpm, l.accounts[provider].concurrency = rpm, concurrency
	l.dispatch()
}

// SetLimits updates a model's limits and keeps its current usage.
func (l *Limiter) SetLimits(model, provider string, rpm, concurrency int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.models[model]
	if b == nil {
		b = &bucket{}
		l.models[model] = b
	}
	b.account, b.rpm, b.concurrency = provider, max(rpm, 1), max(concurrency, 1)
	l.dispatch()
}

// Ensure creates or updates one lane and, if accountRPM is above 0, the account
// it draws on. Usage so far is kept.
func (l *Limiter) Ensure(lane, account string, rpm, concurrency, accountRPM, accountConcurrency int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.models[lane] == nil {
		l.models[lane] = &bucket{}
	}
	b := l.models[lane]
	b.account, b.rpm, b.concurrency = account, max(rpm, 1), max(concurrency, 1)
	if accountRPM > 0 {
		if l.accounts[account] == nil {
			l.accounts[account] = &bucket{}
		}
		l.accounts[account].rpm, l.accounts[account].concurrency = accountRPM, accountConcurrency
	}
}

// Acquire waits for a slot on the first available model. Lanes of one model that
// stand next to each other are equals: the key used longest ago is taken. The caller must call
// release exactly once. A retry goes to the front of the line.
func (l *Limiter) Acquire(ctx context.Context, agent string, models []string, retry bool) (string, func(), error) {
	w := &waiter{agent: agent, models: models, grant: make(chan string, 1)}
	l.mu.Lock()
	if len(l.queues[agent]) == 0 {
		if retry {
			l.ring = slices.Insert(l.ring, 0, agent)
		} else {
			l.ring = append(l.ring, agent)
		}
	}
	if retry {
		l.queues[agent] = slices.Insert(l.queues[agent], 0, w)
	} else {
		l.queues[agent] = append(l.queues[agent], w)
	}
	l.waiting++
	l.dispatch()
	if !retry && l.waiting > l.maxQueue && l.remove(w) {
		l.mu.Unlock()
		return "", nil, errQueueFull
	}
	l.mu.Unlock()

	release := func(m string) func() { return func() { l.release(m) } }
	select {
	case m := <-w.grant:
		return m, release(m), nil
	case <-ctx.Done():
	}
	l.mu.Lock()
	l.remove(w)
	l.mu.Unlock()
	select {
	case m := <-w.grant: // granted while the context was ending
		l.release(m)
	default:
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "", nil, errQueueTimeout
	}
	return "", nil, ctx.Err()
}

// Block pauses a model, or its whole account when accountWide is set.
func (l *Limiter) Block(model string, d time.Duration, accountWide bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.models[model]
	if accountWide && b != nil && l.accounts[b.account] != nil {
		b = l.accounts[b.account]
	}
	if until := time.Now().Add(d); b != nil && until.After(b.blockedUntil) {
		b.blockedUntil = until
	}
	l.dispatch()
}

// keyRests is how long a rotating key rests after hitting a limit, each time it
// happens again without an answered request in between.
var keyRests = []time.Duration{90 * time.Second, 3 * time.Minute, 10 * time.Minute}

// keyBucket is the budget of a lane's key. l.mu is held.
func (l *Limiter) keyBucket(lane string) *bucket {
	b := l.models[lane]
	if b != nil && l.accounts[b.account] != nil {
		return l.accounts[b.account]
	}
	return b
}

// Rest pauses a rotating key's use of one model after the provider said it has
// sent too much: at least as long as the provider asks, and longer each time it
// happens again. When the provider did not say whether it counts by model or by
// key, the key's other models carry on until one of them is refused too; then the
// whole key rests.
func (l *Limiter) Rest(lane string, wait time.Duration) { l.rest(lane, wait, true) }

// RestModel is Rest for a limit the provider says is this model's alone.
func (l *Limiter) RestModel(lane string, wait time.Duration) { l.rest(lane, wait, false) }

func (l *Limiter) rest(lane string, wait time.Duration, mayBeKeyWide bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.models[lane]
	if b == nil {
		return
	}
	now := time.Now()
	// Requests already in flight report the same limit, so count it once.
	if !now.Before(b.limitedUntil) {
		if now.Sub(b.limitedUntil) > time.Hour {
			b.strikes = 0
		}
		b.strikes++
	}
	wait = max(wait, keyRests[min(max(b.strikes, 1), len(keyRests))-1])
	until := now.Add(wait)
	b.limitedUntil = later(b.limitedUntil, until)
	b.blockedUntil = later(b.blockedUntil, until)
	if key := l.accounts[b.account]; key != nil && mayBeKeyWide {
		for _, other := range l.models {
			if other != b && other.account == b.account && now.Before(other.limitedUntil) {
				key.blockedUntil = later(key.blockedUntil, until)
				break
			}
		}
	}
	l.dispatch()
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// BlockProxy pauses a rotating key briefly after a proxy failure without
// disturbing provider-asked rate-limit rests.
func (l *Limiter) BlockProxy(lane string, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.keyBucket(lane)
	if b != nil {
		b.proxyBlockedUntil = later(b.proxyBlockedUntil, time.Now().Add(d))
	}
	l.dispatch()
}

// WakeProxies clears proxy-caused pauses on all buckets, or only on the given
// account buckets and their lanes, leaving provider-asked rests intact.
func (l *Limiter) WakeProxies(accounts ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear := func(b *bucket) {
		if b != nil {
			b.proxyBlockedUntil = time.Time{}
		}
	}
	if len(accounts) == 0 {
		for _, b := range l.models {
			clear(b)
		}
		for _, a := range l.accounts {
			clear(a)
		}
		l.dispatch()
		return
	}
	for _, acc := range accounts {
		clear(l.accounts[acc])
		for _, b := range l.models {
			if b.account == acc {
				clear(b)
			}
		}
	}
	l.dispatch()
}

// Ready returns the lanes that can start a request immediately.
func (l *Limiter) Ready(lanes []string) (ready []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, lane := range lanes {
		if ok, _ := l.ready(lane, now); ok {
			ready = append(ready, lane)
		}
	}
	return ready
}

// Open leaves out the lanes that are resting until after the given time, which a
// request cannot wait for.
func (l *Limiter) Open(lanes []string, by time.Time) (open []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lane := range lanes {
		b := l.models[lane]
		if b == nil || b.blocked().After(by) {
			continue
		}
		if a := l.accounts[b.account]; a != nil && a.blocked().After(by) {
			continue
		}
		open = append(open, lane)
	}
	return open
}

// Wake ends the rests of a model's lanes and their keys, or of all of them when
// model is empty, so that the next request tries them.
func (l *Limiter) Wake(model string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	wake := func(b *bucket) {
		if b != nil {
			b.blockedUntil, b.proxyBlockedUntil, b.limitedUntil, b.heldUntil, b.strikes = time.Time{}, time.Time{}, time.Time{}, time.Time{}, 0
		}
	}
	for name, b := range l.models {
		if m, _, _ := strings.Cut(name, laneSep); model == "" || m == model {
			wake(b)
			wake(l.accounts[b.account])
		}
	}
	l.dispatch()
}

const (
	heldFor   = time.Minute     // how long a lower limit at once is believed
	busyPause = 5 * time.Second // a key in use somewhere else
)

// Full notes that the provider would not run one more request on a rotating key.
// That clears when a request finishes, so the key is not rested. The refused
// request still counts as running here. Full reports whether others do too, in
// which case waiting for one of them is worthwhile.
func (l *Limiter) Full(lane string) (others bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.keyBucket(lane)
	if b == nil {
		return false
	}
	now := time.Now()
	if b.inflight > 1 {
		b.held, b.heldUntil = b.inflight-1, now.Add(heldFor)
		return true
	}
	if until := now.Add(busyPause); until.After(b.blockedUntil) {
		b.blockedUntil = until
	}
	l.dispatch()
	return false
}

// Recovered notes an answered request, so the lane's next rest is short again.
func (l *Limiter) Recovered(lane string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.models[lane]; b != nil && !time.Now().Before(b.limitedUntil) {
		b.strikes = 0
	}
}

func (l *Limiter) release(model string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.models[model]
	b.inflight--
	if a := l.accounts[b.account]; a != nil {
		a.inflight--
	}
	l.dispatch()
}

// remove drops a waiter and reports whether it was still waiting. l.mu is held.
func (l *Limiter) remove(w *waiter) bool {
	q := l.queues[w.agent]
	i := slices.Index(q, w)
	if i < 0 {
		return false
	}
	l.waiting--
	if q = slices.Delete(q, i, i+1); len(q) == 0 {
		delete(l.queues, w.agent)
		l.ring = slices.DeleteFunc(l.ring, func(a string) bool { return a == w.agent })
	} else {
		l.queues[w.agent] = q
	}
	return true
}

func (l *Limiter) ready(model string, now time.Time) (bool, time.Duration) {
	b := l.models[model]
	if b == nil {
		return false, 0
	}
	ok, wait := b.ready(now, l.window)
	if a := l.accounts[b.account]; a != nil {
		aok, await := a.ready(now, l.window)
		ok, wait = ok && aok, max(wait, await)
	}
	return ok, wait
}

// pick returns the lane to start now, if any, and otherwise how long until one
// may be ready. l.mu is held.
func (l *Limiter) pick(lanes []string, now time.Time) (best string, next time.Duration) {
	oldest := 0
	for i, lane := range lanes {
		model, key, _ := strings.Cut(lane, laneSep)
		ok, wait := l.ready(lane, now)
		if ok && (best == "" || l.used[key] < oldest) {
			best, oldest = lane, l.used[key]
		}
		if !ok && wait > 0 && (next == 0 || wait < next) {
			next = wait
		}
		last := i+1 == len(lanes)
		if !last {
			following, _, _ := strings.Cut(lanes[i+1], laneSep)
			last = following != model
		}
		if last && best != "" { // the end of this model's lanes
			return best, next
		}
	}
	return "", next
}

// dispatch grants every slot it can, one agent at a time in turn, then sets a
// timer for the next one. There is no polling. l.mu is held.
func (l *Limiter) dispatch() {
	now := time.Now()
	var next time.Duration
	for progress := true; progress; {
		progress = false
	turns:
		for _, agent := range l.ring {
			w := l.queues[agent][0]
			m, wait := l.pick(w.models, now)
			if wait > 0 && (next == 0 || wait < next) {
				next = wait
			}
			if m == "" {
				continue
			}
			for _, b := range []*bucket{l.models[m], l.accounts[l.models[m].account]} {
				if b != nil {
					b.inflight++
					b.starts = append(b.starts, now)
				}
			}
			l.seq++
			_, key, _ := strings.Cut(m, laneSep)
			l.used[key] = l.seq
			l.remove(w)
			if i := slices.Index(l.ring, agent); i >= 0 { // back of the line
				l.ring = append(slices.Delete(l.ring, i, i+1), agent)
			}
			w.grant <- m
			progress = true
			break turns
		}
	}
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if next > 0 && l.waiting > 0 {
		l.timer = time.AfterFunc(next, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.dispatch()
		})
	}
}

// RetryAfter estimates how long until one of the models can start a request.
func (l *Limiter) RetryAfter(models []string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	best := time.Duration(-1)
	for _, m := range models {
		if _, wait := l.ready(m, time.Now()); best < 0 || wait < best {
			best = wait
		}
	}
	return max(best, time.Second)
}

type LimitStatus struct {
	InFlight       int `json:"in_flight"`
	InWindow       int `json:"requests_in_window"`
	RPM            int `json:"rpm"`
	Concurrency    int `json:"concurrency"`
	BlockedSeconds int `json:"blocked_seconds"`
}

// Status reports usage per model and per provider account.
func (l *Limiter) Status() (waiting int, limits, accounts map[string]LimitStatus) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	stat := func(b *bucket) LimitStatus {
		b.ready(now, l.window) // drops expired starts
		return LimitStatus{b.inflight, len(b.starts), b.rpm, b.concurrency, int(max(0, b.blocked().Sub(now)).Seconds())}
	}
	limits = map[string]LimitStatus{}
	for m, b := range l.models {
		limits[m] = stat(b)
	}
	accounts = map[string]LimitStatus{}
	for p, b := range l.accounts {
		accounts[p] = stat(b)
	}
	return l.waiting, limits, accounts
}
