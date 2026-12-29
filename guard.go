package main

import (
	"fmt"
	"sync"
	"time"
)

const repeatLimit, repeatWindow = 6, 5 * time.Minute

type agentActivity struct {
	recent  []time.Time // requests in the last hour
	repeats []repeat
}

type repeat struct {
	hash [32]byte
	at   time.Time
}

// Guard spots an agent that is stuck in a loop.
type Guard struct {
	mu     sync.Mutex
	agents map[string]*agentActivity
}

func NewGuard() *Guard { return &Guard{agents: map[string]*agentActivity{}} }

func (g *Guard) get(agent string) *agentActivity {
	a := g.agents[agent]
	if a == nil {
		a = &agentActivity{}
		g.agents[agent] = a
	}
	i := 0
	for i < len(a.recent) && time.Since(a.recent[i]) >= time.Hour {
		i++
	}
	a.recent = append(a.recent[:0], a.recent[i:]...)
	j := 0
	for j < len(a.repeats) && time.Since(a.repeats[j].at) >= repeatWindow {
		j++
	}
	a.repeats = append(a.repeats[:0], a.repeats[j:]...)
	return a
}

// Admit counts a request and returns why the agent should be paused, if so.
func (g *Guard) Admit(agent string, hourlyLimit int) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.get(agent)
	if len(a.recent) >= hourlyLimit {
		return fmt.Sprintf("more than %d requests in an hour", hourlyLimit)
	}
	a.recent = append(a.recent, time.Now())
	return ""
}

// Answered notes a successful request. Retries after errors are not counted, so
// only an agent repeating work that already succeeded is paused.
func (g *Guard) Answered(agent string, hash [32]byte) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.get(agent)
	a.repeats = append(a.repeats, repeat{hash, time.Now()})
	n := 0
	for _, r := range a.repeats {
		if r.hash == hash {
			n++
		}
	}
	if n >= repeatLimit {
		return fmt.Sprintf("sent the same request %d times in %s", n, repeatWindow)
	}
	return ""
}

// Refund removes a request that never reached the provider.
func (g *Guard) Refund(agent string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if a := g.get(agent); len(a.recent) > 0 {
		a.recent = a.recent[:len(a.recent)-1]
	}
}

func (g *Guard) LastHour(agent string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.get(agent).recent)
}

func (g *Guard) Forget(agent string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.agents, agent)
}
