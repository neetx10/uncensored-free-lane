package main

import (
	"slices"
	"strings"
)

// Key rotation, off by default. Each provider uses its one active key. With
// rotation on, all of its keys are used in turn, and each key has its own
// limits and daily count. A model paired with a key is a "lane": "model" for the
// active key, "model#keyID" for a key in rotation.
const laneSep = "#"

// keysFor lists what a provider's requests may use: "" stands for the active
// key, otherwise each entry is the ID of a key in rotation.
func keysFor(st *State, provider string) (ids []string) {
	if !st.Rotate[provider] {
		if st.Active[provider] == "" {
			return nil
		}
		return []string{""}
	}
	for _, k := range st.ProviderKeys {
		if k.Provider == provider {
			ids = append(ids, k.ID)
		}
	}
	return ids
}

// scoped names something that belongs to one key: a lane, an account budget or
// a daily count.
func scoped(name, key string) string {
	if key == "" {
		return name
	}
	return name + laneSep + key
}

// ensureLane gives a rotating key its own limits.
func (rt *Router) ensureLane(m Model, p *Provider, key string) {
	if key == "" {
		return // set when the model list is read
	}
	accountRPM, accountConc := p.rpm, p.conc
	if p.ID == uncensoredLabs && !rt.cfg.SharedLimit {
		accountRPM, accountConc = 0, 0
	}
	rt.limiter.Ensure(scoped(m.ID, key), scoped(p.ID, key), m.Free.RPM, m.Free.Concurrency, accountRPM, accountConc)
}

// lanes expands models into the lanes that can take this request now, keeping
// the models' order. Keys in skip have already failed for it.
func (rt *Router) lanes(st *State, models []string, req *Request, skip map[string]bool) (lanes []string) {
	free, _ := rt.catalog.Free()
	for _, id := range models {
		i := slices.IndexFunc(free, func(m Model) bool { return m.ID == id })
		if i < 0 {
			continue
		}
		p := rt.catalog.Get(free[i].Provider)
		for _, key := range keysFor(st, p.ID) {
			if !skip[key] && !skip[scoped(id, key)] && rt.quota.Left(p, scoped(p.ID, key), estimate(p, req)) {
				rt.ensureLane(free[i], p, key)
				lanes = append(lanes, scoped(id, key))
			}
		}
	}
	return lanes
}

// hasLane reports whether any of the lanes belongs to the model.
func hasLane(lanes []string, model string) bool {
	return slices.ContainsFunc(lanes, func(l string) bool {
		m, _, _ := strings.Cut(l, laneSep)
		return m == model
	})
}
