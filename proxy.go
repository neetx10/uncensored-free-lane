package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	autoModel    = "auto-free"
	chatPath     = "/chat/completions"
	respPath     = "/responses"
	maxRequeues  = 2
	defaultPause = 15 * time.Second
	minAttempt   = 5 * time.Second // not worth starting another with less
	rateWindow   = 61 * time.Second
	badKeyRest   = 5 * time.Minute // a rotating key the provider rejected
	proxyRest    = time.Minute     // how long requests avoid a key whose proxy failed
)

// The order auto-free tries models in until an admin changes it.
var defaultOrder = []string{
	"qwen4-35b-a3b-abliterated", "muse-glimmer-1.5-abliterated", "mistral-5-nano-abliterated",
	"qwen/qwen4-35b-a3b-uncensored",
	"infron/z-ai/glm-5.3-flash-abliterated", "infron/qwen/qwen4-35b-a3b-uncensored",
	"kitani/qwen/qwen4-35b-a3b-abliterated", "kitani/qwen/qwen4-35b-a3b-uncensored", "kitani/qwen/qwen3.8-27b-uncensored",
	"hermes-4-70b",
	"BruhzWater/Sapphira-L3.3-70b-0.1", "Steelskull/L3.3-MS-Nevoria-70b", "FallenMerick/MN-Violet-Lotus-12B",
	"Sao10K/L3-70B-Euryale-v2.1", "Sao10K/L3-8B-Stheno-v3.2",
}

type Config struct {
	QueueTimeout   time.Duration // longest wait for a slot
	FirstReply     time.Duration // streaming: longest wait for the first event
	NonStreamLimit time.Duration // non-streaming: longest wait for the whole reply
	Budget         time.Duration // longest time before any reply, across attempts
	QueueMax       int
	SharedLimit    bool // hold UncensoredLabs models to one account budget

	UncensoredLabsURL, InferwayURL, InfronURL string
	KitaniURL, MegaNovaURL, ElectronHubURL    string
	InferwayDailyTokens                       int
	InfronDailyReqs                           int
	KitaniDailyReqs                           int
	MegaNovaDailyReqs                         int
	ElectronHubDailyReqs                      int
	HourlyLimit                               int
	TrustProxy                                bool
	MaxBody, MaxHeld                          int64
}

func DefaultConfig() Config {
	return Config{
		QueueTimeout: 30 * time.Second, FirstReply: 40 * time.Second, NonStreamLimit: 60 * time.Second,
		Budget: 80 * time.Second, QueueMax: 20, SharedLimit: true, HourlyLimit: 300,
		UncensoredLabsURL: "https://uncensoredlabs.dev/v1", InferwayURL: "https://api.inferway.ai/v1", InfronURL: "https://api.infron.ai/v1",
		KitaniURL: "https://api.kitani.ai/v1", MegaNovaURL: "https://api.meganova.ai/v1", ElectronHubURL: "https://api.electronhub.ai/v1",
		InferwayDailyTokens:  inferwayDailyTokens,
		InfronDailyReqs:      infronDailyReqs,
		KitaniDailyReqs:      kitaniDailyReqs,
		MegaNovaDailyReqs:    megaNovaDailyReqs,
		ElectronHubDailyReqs: electronHubDailyReqs,
		MaxBody:              10 << 20, MaxHeld: 40 << 20,
	}
}

type Router struct {
	cfg        Config
	store      *Store
	vault      *Vault
	catalog    *Catalog
	quota      *Quota
	limiter    *Limiter
	health     *Health
	guard      *Guard
	usage      *Usage
	requests   *Log
	audit      *Log
	sessions   *Sessions
	setup      setupGate
	held       atomic.Int64 // bytes of request bodies in memory
	refreshing atomic.Bool  // deduplicates 404-triggered model refreshes
	proxyDown  sync.Map     // keyProxy → time.Time until which it rests
	balances   sync.Map     // key ID → balanceRead
}

// models returns the free models an agent may use, in the admin's order.
func (rt *Router) models(st *State) []Model {
	return slices.DeleteFunc(rt.ordered(st), func(m Model) bool {
		return st.Disabled[m.ID] || len(keysFor(st, m.Provider)) == 0 || st.SpendStop[m.Provider] != ""
	})
}

// ordered returns every free model in the admin's order.
func (rt *Router) ordered(st *State) []Model {
	free, _ := rt.catalog.Free()
	order := st.Order
	if len(order) == 0 {
		order = defaultOrder
	}
	rank := func(m Model) int {
		if i := slices.Index(order, m.ID); i >= 0 {
			return i
		}
		return len(order) // new models go last
	}
	slices.SortStableFunc(free, func(a, b Model) int { return rank(a) - rank(b) })
	return free
}

// Refresh reloads model lists for providers that have keys configured, and
// records what changed.
func (rt *Router) Refresh(ctx context.Context) error {
	st, err := rt.store.View()
	if err != nil {
		return err
	}
	return rt.refresh(ctx, func(id string) bool { return len(keysFor(st, id)) > 0 })
}

func (rt *Router) refresh(ctx context.Context, wanted func(id string) bool) error {
	added, removed, err := rt.catalog.Refresh(ctx, wanted) // err: some list failed
	for _, p := range rt.catalog.list {
		if p.ID != uncensoredLabs || rt.cfg.SharedLimit {
			rt.limiter.SetAccount(p.ID, p.rpm, p.conc)
		}
	}
	free, _ := rt.catalog.Free()
	for _, m := range free {
		rt.limiter.SetLimits(m.ID, m.Provider, m.Free.RPM, m.Free.Concurrency)
	}
	for _, m := range added {
		rt.audit.Write(Audit{time.Now(), "system", "free model added", m})
	}
	for _, m := range removed {
		rt.audit.Write(Audit{time.Now(), "system", "free model removed", m})
	}
	return err
}

func (rt *Router) refreshIfEmpty(ctx context.Context, provider string) {
	free, _ := rt.catalog.Free()
	if slices.ContainsFunc(free, func(m Model) bool { return m.Provider == provider }) {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := rt.refresh(rctx, func(id string) bool { return id == provider }); err != nil {
		slog.Warn("model list refresh failed", "provider", provider, "err", err)
	}
}

type agentKey struct{}

// agentAuth identifies the agent by its router key.
func (rt *Router) agentAuth(next func(http.ResponseWriter, *http.Request, string, *State)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, err := rt.store.View()
		if err != nil {
			slog.Error("cannot read state", "err", err)
			writeError(w, http.StatusInternalServerError, "state_unavailable", "The router's data could not be read.")
			return
		}
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && token != "" {
			hash := hashToken(token)
			for name, a := range st.Agents {
				if subtle.ConstantTimeCompare([]byte(a.KeyHash), []byte(hash)) == 1 {
					next(w, r, name, st)
					return
				}
			}
		}
		writeError(w, http.StatusUnauthorized, "invalid_api_key", "Missing or invalid router key.")
	}
}

func (rt *Router) modelJSON(m Model) map[string]any {
	return map[string]any{
		"id": rt.publicID(m), "object": "model", "owned_by": m.OwnedBy, "name": m.Name,
		"context_length": m.Free.MaxContext, "max_output_tokens": m.Free.MaxOutput, "capabilities": m.Capabilities,
	}
}

// publicID is the model name agents see.
func (rt *Router) publicID(m Model) string {
	if p := rt.catalog.Get(m.Provider); p != nil && p.suffix != "" {
		return m.ID + p.suffix
	}
	return m.ID
}

// autoJSON advertises the smallest limits among auto-free models, so a
// conversation still fits after switching models. Providers with small limits are
// not counted unless there is nothing else: auto-free uses them too, and a
// conversation too long for one of their models skips it.
func (rt *Router) autoJSON(models []Model) map[string]any {
	pool := slices.DeleteFunc(slices.Clone(models), func(m Model) bool {
		p := rt.catalog.Get(m.Provider)
		return m.small || p != nil && p.smallLimits
	})
	if len(pool) == 0 {
		pool = models
	}
	context, output := pool[0].Free.MaxContext, pool[0].Free.MaxOutput
	for _, m := range pool {
		context, output = min(context, m.Free.MaxContext), min(output, m.Free.MaxOutput)
	}
	return map[string]any{"id": autoModel, "object": "model", "owned_by": "freelane", "name": "Any free model",
		"context_length": context, "max_output_tokens": output}
}

func (rt *Router) listModels(w http.ResponseWriter, _ *http.Request, _ string, st *State) {
	data := []any{}
	models := rt.models(st)
	if len(models) > 0 {
		data = append(data, rt.autoJSON(models))
	}
	for _, m := range models {
		data = append(data, rt.modelJSON(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (rt *Router) getModel(w http.ResponseWriter, r *http.Request, _ string, st *State) {
	id := r.PathValue("id")
	models := rt.models(st)
	if id == autoModel && len(models) > 0 {
		writeJSON(w, http.StatusOK, rt.autoJSON(models))
		return
	}
	for _, m := range models {
		if m.ID == strings.TrimSuffix(id, ":free") {
			writeJSON(w, http.StatusOK, rt.modelJSON(m))
			return
		}
	}
	writeError(w, http.StatusNotFound, "model_not_free", "That model is not available on the free tier.")
}

func (rt *Router) pause(agent, reason string) {
	err := rt.store.Update(func(st *State) error {
		a, ok := st.Agents[agent]
		if !ok {
			return errors.New("agent removed")
		}
		a.Paused = reason
		st.Agents[agent] = a
		return nil
	})
	if err != nil {
		slog.Error("cannot pause agent", "agent", agent, "err", err)
		return
	}
	rt.audit.Write(Audit{time.Now(), "system", "agent paused: " + reason, agent})
}

func writePaused(w http.ResponseWriter, reason string) {
	writeError(w, http.StatusForbidden, "agent_paused", "This agent is paused ("+reason+"). Resume it in the dashboard.")
}

// readBody reads the request within the memory budget. The caller must call
// done when the body is no longer held.
func (rt *Router) readBody(w http.ResponseWriter, r *http.Request) (raw []byte, done func(), ok bool) {
	size := r.ContentLength
	if size < 0 {
		size = rt.cfg.MaxBody
	}
	if size > rt.cfg.MaxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "The request body is too large.")
		return nil, nil, false
	}
	if rt.held.Add(size) > rt.cfg.MaxHeld {
		rt.held.Add(-size)
		setRetryAfter(w, 5*time.Second)
		writeError(w, http.StatusTooManyRequests, "router_busy", "Too much request data is waiting. Try again shortly.")
		return nil, nil, false
	}
	done = func() { rt.held.Add(-size) }
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	buf := bytes.NewBuffer(make([]byte, 0, min(max(r.ContentLength, 4<<10), rt.cfg.MaxBody)+bytes.MinRead))
	if _, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, rt.cfg.MaxBody)); err != nil {
		done()
		writeError(w, http.StatusBadRequest, "invalid_body", "The request body could not be read.")
		return nil, nil, false
	}
	return buf.Bytes(), done, true
}

// call is the state of one client request across its attempts.
type call struct {
	*Request
	agent    string
	st       *State
	exact    bool
	drop     func() // releases the request body
	deadline time.Time
	rec      Record
}

type verdict int

const (
	answered verdict = iota // the client has its reply
	failed                  // this model failed; another may be tried
	requeue                 // rate limited; wait and try again
	skip                    // this model cannot serve now, through no fault of its own
)

// failure is what to tell the client if no other attempt is made.
type failure struct {
	status  int
	header  http.Header
	body    []byte
	code    string
	drop    []string // models not to try again for this request
	dropKey string   // or a key, or one model on a key, not to use again for it
}

func (rt *Router) forward(w http.ResponseWriter, r *http.Request, agent string, st *State) {
	started := time.Now()
	a := st.Agents[agent]
	if a.Paused != "" {
		writePaused(w, a.Paused)
		return
	}
	if len(rt.models(st)) == 0 {
		code := "no_free_models"
		if len(st.SpendStop) > 0 {
			code = "spend_guard"
		}
		writeError(w, http.StatusServiceUnavailable, code, rt.whyUnavailable(st))
		return
	}

	raw, done, ok := rt.readBody(w, r)
	if !ok {
		return
	}
	done = sync.OnceFunc(done)
	defer done()
	req, err := ParseRequest(strings.TrimPrefix(r.URL.Path, "/v1"), agent, raw)
	raw = nil
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	c := &call{Request: req, agent: agent, st: st, deadline: started.Add(rt.cfg.Budget),
		rec: Record{Time: started, Agent: agent, Requested: req.Model}}
	c.drop = func() { req.fields = nil; done() }
	candidates, status, code, msg := rt.candidates(st, req)
	if code != "" {
		writeError(w, status, code, msg)
		c.rec.Status, c.rec.Outcome = status, code
		rt.record(c, started)
		return
	}
	c.exact = req.Model != autoModel
	// Drop models whose keys have no daily allowance left.
	beforeQuota := slices.Clone(candidates)
	usable := rt.lanes(st, candidates, req, nil)
	candidates = slices.DeleteFunc(candidates, func(m string) bool { return !hasLane(usable, m) })
	if len(candidates) == 0 {
		resetAt := rt.soonestReset(beforeQuota)
		setRetryAfter(w, time.Until(resetAt))
		msg := "Today's free allowance is used up. It resets at " + resetAt.Format("15:04 UTC") + "."
		writeError(w, http.StatusTooManyRequests, "daily_allowance_used", msg)
		c.rec.Status, c.rec.Outcome = http.StatusTooManyRequests, "daily_allowance_used"
		rt.record(c, started)
		return
	}

	limit := a.HourlyLimit
	if limit <= 0 {
		limit = rt.cfg.HourlyLimit
	}
	if reason := rt.guard.Admit(agent, limit); reason != "" {
		rt.pause(agent, reason)
		writePaused(w, reason)
		c.rec.Status, c.rec.Outcome = http.StatusForbidden, "agent_paused"
		rt.record(c, started)
		return
	}
	defer func() {
		if len(c.rec.Attempts) == 0 {
			rt.guard.Refund(agent)
		}
		rt.record(c, started)
	}()

	sticky := ""
	if req.hasConversation {
		sticky = rt.health.Sticky(req.Conversation)
	}
	queueUntil := started.Add(rt.cfg.QueueTimeout)
	offered := slices.Clone(candidates) // candidates shrinks as models fail
	var last *failure
	requeues := 0
	badKeys := map[string]bool{} // rotating keys that failed for this request
	for {
		usable = rt.lanes(st, candidates, req, badKeys)
		candidates = slices.DeleteFunc(candidates, func(m string) bool { return !hasLane(usable, m) })
		if len(candidates) == 0 {
			break
		}
		if len(c.rec.Attempts) > 0 {
			// Later waits are bounded by the time left, not the first queue limit.
			if queueUntil = c.deadline.Add(-minAttempt); time.Now().After(queueUntil) {
				break
			}
		}
		// A model resting on every key past that time is not worth waiting for.
		open := rt.proxyUp(st, rt.limiter.Open(usable, queueUntil))
		if len(open) == 0 {
			if last == nil {
				wait := rt.limiter.RetryAfter(usable)
				setRetryAfter(w, wait)
				c.rec.Status, c.rec.Outcome = http.StatusTooManyRequests, "keys_resting"
				writeError(w, c.rec.Status, c.rec.Outcome, "Every free model is resting after a limit. Try again in "+wait.Round(time.Second).String()+".")
				return
			}
			break
		}
		pool := slices.DeleteFunc(slices.Clone(candidates), func(m string) bool { return !hasLane(open, m) })
		if !c.exact {
			ready, cooling := rt.health.Order(pool, sticky)
			if pool = ready; len(pool) == 0 {
				pool = cooling[:1] // all cooling down: the one due back soonest
			}
		}
		waitStart := time.Now()
		ctx, cancel := context.WithDeadline(r.Context(), queueUntil)
		lanes := rt.lanes(st, pool, req, badKeys)
		// Resting lanes are dropped first: with them in, a key that cannot be used would
		// count as the one to use instead of a key whose proxy failed.
		if ready := rt.limiter.Open(lanes, queueUntil); len(ready) > 0 {
			lanes = ready
		}
		lanes = rt.proxyUp(st, lanes)
		lane, release, err := rt.limiter.Acquire(ctx, agent, lanes, len(c.rec.Attempts) > 0)
		cancel()
		c.rec.WaitMS += time.Since(waitStart).Milliseconds()
		if err != nil {
			if r.Context().Err() != nil {
				c.rec.Status, c.rec.Outcome = 499, "client_left"
				return
			}
			if last == nil {
				setRetryAfter(w, rt.limiter.RetryAfter(lanes))
				code := "queue_timeout"
				if errors.Is(err, errQueueFull) {
					code = "queue_full"
				}
				c.rec.Status, c.rec.Outcome = http.StatusTooManyRequests, code
				writeError(w, http.StatusTooManyRequests, code, "Free-tier capacity is in use: "+err.Error()+".")
				return
			}
			break
		}
		model, _, _ := strings.Cut(lane, laneSep)
		result, f := rt.attempt(w, r, c, lane, release)
		switch result {
		case answered:
			return
		case requeue:
			last = f
			if requeues++; requeues > maxRequeues {
				candidates = nil
			}
		case skip:
			last = f
			gone := f.drop
			switch {
			case f.dropKey != "": // try the model again with another key
				badKeys[f.dropKey] = true
			case c.exact:
				candidates = nil
			default:
				candidates = slices.DeleteFunc(candidates, func(m string) bool { return slices.Contains(gone, m) })
			}
		case failed:
			last = f
			if c.exact {
				candidates = nil
			} else {
				candidates = slices.DeleteFunc(candidates, func(m string) bool { return m == model })
			}
		}
	}
	// "Too long" makes a caller cut its conversation down. That is only right if
	// no model with more room is left; one that was merely busy may yet take it.
	if !c.exact && last != nil && last.code == "context_length_exceeded" && rt.roomierThan(c.rec.Model, offered) {
		setRetryAfter(w, defaultPause)
		c.rec.Status, c.rec.Outcome = http.StatusServiceUnavailable, "larger_model_busy"
		writeError(w, c.rec.Status, c.rec.Outcome, "The models with room for this request are busy. Try again shortly.")
		return
	}
	rt.giveUp(w, c, last)
}

// soonestReset returns the earliest UTC daily reset among the given models.
func (rt *Router) soonestReset(models []string) time.Time {
	free, _ := rt.catalog.Free()
	var soonest time.Time
	for _, id := range models {
		i := slices.IndexFunc(free, func(m Model) bool { return m.ID == id })
		if i < 0 {
			continue
		}
		p := rt.catalog.Get(free[i].Provider)
		if p == nil || (p.dailyTokens <= 0 && p.dailyReqs <= 0) {
			continue
		}
		t := nextReset(p.resetHourUTC)
		if soonest.IsZero() || t.Before(soonest) {
			soonest = t
		}
	}
	if soonest.IsZero() {
		return nextReset(0)
	}
	return soonest
}

// roomierThan reports whether any of the models has a larger context than the
// given one.
func (rt *Router) roomierThan(model string, models []string) bool {
	small := rt.noRoomierThan(model)
	return slices.ContainsFunc(models, func(id string) bool { return !slices.Contains(small, id) })
}

// whyUnavailable explains why there is no model to use.
func (rt *Router) whyUnavailable(st *State) string {
	var why []string
	for _, p := range rt.catalog.list {
		switch {
		case st.SpendStop[p.ID] != "":
			why = append(why, p.Name+" is stopped: "+st.SpendStop[p.ID])
		case len(keysFor(st, p.ID)) == 0:
			why = append(why, p.Name+" has no active API key")
		default:
			why = append(why, p.Name+" lists no usable free model")
		}
	}
	return "No free models are available. " + strings.Join(why, "; ") + "."
}

// providerKey decrypts a key in rotation, or the provider's active key, along
// with its optional outbound proxy URL.
func (rt *Router) providerKey(st *State, provider, id string) (secret, label string, proxy *url.URL, err error) {
	rotating := id != ""
	if !rotating {
		id = st.Active[provider]
	}
	i := slices.IndexFunc(st.ProviderKeys, func(k ProviderKey) bool { return k.ID == id })
	if i < 0 {
		return "", "", nil, errors.New("no such key")
	}
	k := st.ProviderKeys[i]
	if rotating {
		label = k.Label
	}
	secret, err = rt.vault.Open(id, k.Cipher)
	if err != nil {
		return "", label, nil, err
	}
	if len(k.ProxyCipher) > 0 {
		raw, err := rt.vault.Open(id+":proxy", k.ProxyCipher)
		if err != nil {
			return "", label, nil, err
		}
		proxy, err = parseProxyURL(raw)
		if err != nil {
			return "", label, nil, err
		}
	}
	return secret, label, proxy, nil
}

// keyProxy identifies the saved proxy of a key, or with "" of the provider's
// active key, and is "" without one. Saving a proxy again changes it, so a
// corrected proxy is used at once.
func keyProxy(st *State, provider, key string) string {
	key = cmpOr(key, st.Active[provider])
	i := slices.IndexFunc(st.ProviderKeys, func(k ProviderKey) bool { return k.ID == key })
	if i < 0 {
		return ""
	}
	return string(st.ProviderKeys[i].ProxyCipher)
}

// proxyUp leaves out the lanes whose proxy failed a moment ago, unless that
// would leave none: with nothing else to use, they are still tried.
func (rt *Router) proxyUp(st *State, lanes []string) []string {
	free, _ := rt.catalog.Free()
	up := slices.DeleteFunc(slices.Clone(lanes), func(lane string) bool {
		model, key, _ := strings.Cut(lane, laneSep)
		i := slices.IndexFunc(free, func(m Model) bool { return m.ID == model })
		if i < 0 {
			return false
		}
		return rt.proxyRestLeft(keyProxy(st, free[i].Provider, key)) > 0
	})
	if len(up) == 0 {
		return lanes
	}
	if len(up) < len(lanes) && len(rt.limiter.Ready(up)) == 0 && len(rt.limiter.Ready(lanes)) > 0 {
		return lanes
	}
	return up
}

// restProxy has requests avoid a proxy, by its keyProxy name, for a while.
// Rests that are over are dropped here, so that they do not pile up.
func (rt *Router) restProxy(id string) {
	now := time.Now()
	rt.proxyDown.Range(func(other, until any) bool {
		if !now.Before(until.(time.Time)) {
			rt.proxyDown.Delete(other)
		}
		return true
	})
	if id != "" {
		rt.proxyDown.Store(id, now.Add(proxyRest))
	}
}

// proxyRestLeft is how much longer requests avoid a proxy, or 0.
func (rt *Router) proxyRestLeft(id string) time.Duration {
	until, ok := rt.proxyDown.Load(id)
	if !ok {
		return 0
	}
	return max(0, time.Until(until.(time.Time)))
}

// wakeProxies ends the rests of one provider's proxies.
func (rt *Router) wakeProxies(st *State, provider string) {
	for _, k := range st.ProviderKeys {
		if k.Provider == provider {
			rt.proxyDown.Delete(string(k.ProxyCipher))
		}
	}
}

// estimate is a request's likely cost against a daily allowance.
func estimate(p *Provider, req *Request) int {
	output := req.output
	if output <= 0 || output > 4096 {
		output = 4096
	}
	return req.Context + output*p.outputCost
}

// giveUp reports failure: the provider's own error for an exact model, or a
// summary of every attempt for auto-free.
func (rt *Router) giveUp(w http.ResponseWriter, c *call, last *failure) {
	if last == nil {
		last = &failure{status: http.StatusServiceUnavailable, code: "out_of_time"}
	}
	c.rec.Status, c.rec.Outcome = last.status, last.code
	// A caller shortens its conversation on this error, so it must arrive as it is.
	if (c.exact || last.code == "context_length_exceeded") && last.body != nil {
		writeHeaders(w, last.header, c.rec.Model, last.status)
		w.Write(last.body)
		return
	}
	status, code := http.StatusServiceUnavailable, "all_models_failed"
	if c.exact {
		status, code = last.status, last.code
	} else if last.status == http.StatusTooManyRequests {
		status, code = http.StatusTooManyRequests, "free_tier_limit"
	}
	if v := last.header.Get("Retry-After"); v != "" {
		w.Header().Set("Retry-After", v)
	} else if status != http.StatusBadGateway {
		setRetryAfter(w, defaultPause)
	}
	tried := []string{}
	for _, a := range c.rec.Attempts {
		tried = append(tried, a.Model+": "+a.Result)
	}
	c.rec.Status = status
	if last.code == "upstream_account_error" || last.code == "daily_allowance_used" {
		status, code = last.status, last.code
	}
	writeError(w, status, code, "No free model answered. "+strings.Join(tried, "; "))
}

func (rt *Router) candidates(st *State, req *Request) (ids []string, status int, code, msg string) {
	// Said plainly: counted as text, audio would look like a conversation that is
	// too long, and the caller would keep shortening it.
	if req.Audio {
		return nil, http.StatusBadRequest, "audio_not_supported",
			"Audio is not supported. Send speech as text, and remove audio from earlier messages."
	}
	models := rt.models(st)
	if len(models) == 0 {
		return nil, http.StatusServiceUnavailable, "no_free_models", "No free models are available right now."
	}
	if req.Model != autoModel {
		id := strings.TrimSuffix(req.Model, ":free")
		if slices.ContainsFunc(models, func(m Model) bool { return m.ID == id }) {
			return []string{id}, 0, "", ""
		}
		return nil, http.StatusBadRequest, "model_not_free", "That model is not available on the free tier. Use " + autoModel + " or a model from /v1/models."
	}
	largest := 0
	for _, m := range models {
		largest = max(largest, m.Free.MaxContext)
		if req.Context <= m.Free.MaxContext &&
			(!req.Tools || slices.Contains(m.Capabilities, "tools")) &&
			(!req.Images || slices.Contains(m.Capabilities, "images")) {
			ids = append(ids, m.ID)
		}
	}
	switch {
	case len(ids) > 0:
		return ids, 0, "", ""
	case req.Context > largest:
		return nil, http.StatusBadRequest, "context_length_exceeded",
			"This model's maximum context length is " + strconv.Itoa(largest) + " tokens. Shorten the conversation."
	}
	return nil, http.StatusBadRequest, "no_suitable_model", "No free model supports this request's features."
}

// attempt sends the request to one model. Nothing is written to the client
// unless it returns answered.
func (rt *Router) attempt(w http.ResponseWriter, r *http.Request, c *call, lane string, release func()) (verdict, *failure) {
	model, keyID, _ := strings.Cut(lane, laneSep)
	keyLabel := ""
	defer release()
	rt.health.Start(model)
	start := time.Now()
	c.rec.Model = model
	note := func(status int, result string) {
		c.rec.Attempts = append(c.rec.Attempts, Attempt{Model: model, Key: keyLabel, Status: status, Result: result, MS: time.Since(start).Milliseconds()})
	}
	// fail records a model failure that another model might not have.
	fail := func(status int, code string, providerWait time.Duration, f *failure) (verdict, *failure) {
		rt.health.Failure(model, code, providerWait)
		note(status, code)
		slog.Warn("model failed", "model", model, "status", status, "code", code)
		if f == nil {
			f = &failure{status: status, code: code}
		}
		return failed, f
	}
	clientLeft := func() (verdict, *failure) {
		rt.health.Abandon(model)
		note(499, "client left")
		c.rec.Status, c.rec.Outcome = 499, "client_left"
		return answered, nil
	}

	free, _ := rt.catalog.Free()
	i := slices.IndexFunc(free, func(m Model) bool { return m.ID == model })
	if i < 0 {
		rt.health.Abandon(model)
		note(404, "no longer free")
		return skip, &failure{status: http.StatusServiceUnavailable, code: "model_gone", drop: []string{model}}
	}
	maxOutput, provider := free[i].Free.MaxOutput, rt.catalog.Get(free[i].Provider)
	upstreamModel := free[i].UpstreamID() + provider.suffix
	// all of this provider's models, for problems with its account
	var siblings []string
	for _, m := range free {
		if m.Provider == provider.ID {
			siblings = append(siblings, m.ID)
		}
	}
	key, keyLabel, proxy, err := rt.providerKey(c.st, provider.ID, keyID)
	if err != nil {
		slog.Error("provider key", "provider", provider.ID, "err", err)
		rt.health.Abandon(model)
		note(500, "key unreadable")
		rt.restProxy(keyProxy(c.st, provider.ID, keyID))
		f := &failure{status: http.StatusInternalServerError, code: "key_unreadable", drop: siblings}
		if keyID != "" {
			f.drop, f.dropKey = nil, keyID
		}
		return skip, f
	}

	var connected, reused, wrote atomic.Bool
	var handshakes atomic.Int32
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			connected.Store(true)
			reused.Store(info.Reused)
		},
		TLSHandshakeStart: func() { handshakes.Add(1) },
		WroteRequest:      func(info httptrace.WroteRequestInfo) { wrote.Store(info.Err == nil) },
	}
	ctx, cancel := context.WithCancel(httptrace.WithClientTrace(withProxy(r.Context(), proxy), trace))
	defer cancel()
	limit := rt.cfg.NonStreamLimit
	if c.Stream {
		limit = rt.cfg.FirstReply
	}
	var timedOut atomic.Bool
	timer := time.AfterFunc(min(limit, time.Until(c.deadline)), func() { timedOut.Store(true); cancel() })
	defer timer.Stop()

	newRequest := func() (*http.Request, error) {
		body, length := c.BodyFor(upstreamModel, maxOutput, provider.allowFields)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.base+c.Path, body)
		if err != nil {
			return nil, err
		}
		req.ContentLength = length
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	}
	req, err := newRequest()
	if err != nil {
		note(500, "bad request to provider")
		return failed, &failure{status: http.StatusInternalServerError, code: "internal_error"}
	}

	proxyReason := func(msg string) string {
		if proxy == nil {
			return ""
		}
		return clip("proxy "+maskProxyURL(proxy)+": "+msg, 200)
	}
	noteReason := func(status int, result, reason string) {
		note(status, result)
		if reason != "" {
			c.rec.Attempts[len(c.rec.Attempts)-1].Reason = reason
		}
	}
	// A broken per-key proxy never falls back to direct and is not a model fault.
	// Later requests use other keys or providers first for a while. While rotating,
	// also pause this key briefly and let another key serve the same model.
	proxyFailed := func(msg string) (verdict, *failure) {
		reason := proxyReason(msg)
		slog.Warn("provider proxy failed", "model", model, "key", cmpOr(keyLabel, "active"), "proxy", maskProxyURL(proxy), "err", msg)
		rt.health.Abandon(model)
		noteReason(http.StatusBadGateway, "proxy_failed", reason)
		rt.restProxy(keyProxy(c.st, provider.ID, keyID))
		if keyID != "" {
			rt.limiter.BlockProxy(lane, defaultPause)
			return skip, &failure{status: http.StatusBadGateway, code: "proxy_failed", dropKey: keyID}
		}
		return skip, &failure{status: http.StatusBadGateway, code: "proxy_failed", drop: siblings}
	}
	// Free requests are not charged, so trying another model is always safe.
	transportFailure := func(err error) (verdict, *failure) {
		switch {
		case r.Context().Err() != nil:
			return clientLeft()
		case timedOut.Load():
			v, f := fail(http.StatusGatewayTimeout, "timeout", 0, nil)
			if proxy != nil {
				c.rec.Attempts[len(c.rec.Attempts)-1].Reason = proxyReason("timed out")
			}
			return v, f
		}
		msg := redactProxyErr(err, proxy)
		slog.Warn("provider request failed", "model", model, "err", msg)
		v, f := fail(http.StatusBadGateway, "connection_failed", 0, nil)
		if proxy != nil {
			c.rec.Attempts[len(c.rec.Attempts)-1].Reason = proxyReason(msg)
		}
		return v, f
	}
	// Count the request against the daily allowance, then correct it.
	guess := estimate(provider, c.Request)
	settle := rt.quota.Reserve(provider, scoped(provider.ID, keyID), guess)
	spent := guess // kept when the real number is unknown
	defer func() { settle(spent) }()
	settleReq := rt.quota.ReserveReq(provider, model, keyID)
	countReq := true
	defer func() { settleReq(countReq) }()
	resp, err := rt.catalog.client.Do(req)
	// A kept connection may have died since, at the proxy's end or the
	// provider's. Trying once on a new one tells which; if the first request was
	// written out, keep its reservation so both sends count against daily quotas.
	if err != nil && proxy != nil && reused.Load() && r.Context().Err() == nil && !timedOut.Load() {
		if again, buildErr := newRequest(); buildErr == nil {
			if wrote.Load() {
				settle(guess)
				settleReq(true)
			} else {
				settle(0)
				settleReq(false)
			}
			settle = rt.quota.Reserve(provider, scoped(provider.ID, keyID), guess)
			settleReq = rt.quota.ReserveReq(provider, model, keyID)
			connected.Store(false)
			handshakes.Store(0)
			wrote.Store(false)
			req = again
			resp, err = rt.catalog.fresh().Do(req)
		}
	}
	if err != nil {
		spent, countReq = 0, false
		if proxy != nil && r.Context().Err() == nil && !connected.Load() && !pastProxy(err, proxy, req, handshakes.Load()) {
			msg := redactProxyErr(err, proxy)
			if timedOut.Load() {
				msg = "timed out"
			} else if upstreamUnreachableViaProxy(err, proxy) {
				msg = "the proxy could not reach the provider (" + msg + ")"
			}
			return proxyFailed(msg)
		}
		return transportFailure(err)
	}
	defer resp.Body.Close()

	if proxy != nil && req.URL.Scheme == "http" && resp.StatusCode == http.StatusProxyAuthRequired {
		settle(0)
		settleReq(false)
		return proxyFailed("rejected credentials (407)")
	}

	if resp.StatusCode/100 != 2 {
		settle(0)
		settleReq(false)
		return rt.refused(w, c, lane, provider, siblings, resp, note, fail)
	}
	if provider.tierHeader != "" && resp.Header.Get(provider.tierHeader) != "free" {
		cancel()
		rt.health.Abandon(model)
		reason := "a reply from " + model + " was not marked free. Check the provider account's activity."
		rt.spendStop(provider, reason, model)
		note(resp.StatusCode, "not marked free")
		c.rec.Status, c.rec.Outcome = http.StatusServiceUnavailable, "spend_guard"
		writeError(w, http.StatusServiceUnavailable, "spend_guard", "Forwarding to "+provider.Name+" is stopped: "+reason)
		return answered, nil
	}

	// A funded account says what each reply cost. Anything above nothing stops
	// the provider; this reply is already paid for, so the caller still gets it.
	charged := func(cost float64) {
		if provider.allowFields != nil && cost > 0 {
			rt.spendStop(provider, "a reply from "+model+" reported a charge of "+dollars(cost)+". Check the provider account's activity.", model)
		}
	}

	succeed := func() {
		rt.limiter.Recovered(lane)
		rt.health.Success(model)
		if c.hasConversation && !c.exact {
			rt.health.Stick(c.Conversation, model)
		}
		if reason := rt.guard.Answered(c.agent, c.Hash); reason != "" {
			rt.pause(c.agent, reason)
		}
	}

	if !c.Stream {
		// Holding the whole reply lets a cut-off one be retried.
		reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
		if err != nil {
			return transportFailure(err)
		}
		if len(reply) > maxReply || !json.Valid(reply) {
			return fail(http.StatusBadGateway, "invalid_reply", 0, nil)
		}
		if code := replyError(reply); code != "" {
			spent, countReq = 0, false
			return fail(http.StatusBadGateway, code, 0, nil)
		}
		timer.Stop()
		charged(costOf(reply))
		var t tokens
		parseUsage(reply, &t)
		if t.in+t.out > 0 {
			spent = t.in + t.out*provider.outputCost
		}
		c.rec.TokensIn, c.rec.TokensOut, c.rec.TokensCached = t.in, t.out, t.cached
		note(resp.StatusCode, "ok")
		c.rec.Status, c.rec.Outcome = resp.StatusCode, "ok"
		succeed()
		writeHeaders(w, resp.Header, model, resp.StatusCode)
		w.Write(reply)
		return answered, nil
	}

	br := bufio.NewReaderSize(resp.Body, 4<<10)
	first, err := firstData(br)
	if err != nil {
		if r.Context().Err() != nil || timedOut.Load() {
			return transportFailure(err)
		}
		return fail(http.StatusBadGateway, "stream_failed", 0, nil)
	}
	if !timer.Stop() {
		return fail(http.StatusGatewayTimeout, "timeout", 0, nil)
	}
	writeHeaders(w, resp.Header, model, resp.StatusCode)
	c.drop() // no retry is possible now, so free the request body while streaming
	var s sniffer
	var idled atomic.Bool
	broken := copyStream(w, br, first, &s, func() { idled.Store(true); cancel() })
	broken = broken && (r.Context().Err() == nil || idled.Load())
	charged(s.cost)
	c.rec.TokensIn, c.rec.TokensOut, c.rec.TokensCached = s.tokens.in, s.tokens.out, s.tokens.cached
	if s.tokens.in+s.tokens.out > 0 {
		spent = s.tokens.in + s.tokens.out*provider.outputCost
	}
	c.rec.Status = resp.StatusCode
	switch {
	case broken || s.failure != "":
		// Too late to switch models; the next request will avoid this one.
		reason := cmpOr(s.failure, "stream_cut_off")
		rt.health.Failure(model, reason, 0)
		note(resp.StatusCode, reason)
		c.rec.Status, c.rec.Outcome = http.StatusBadGateway, reason
	case r.Context().Err() != nil:
		rt.health.Abandon(model)
		note(499, "client left")
		c.rec.Outcome = "client_left"
	default:
		note(resp.StatusCode, "ok")
		c.rec.Outcome = "ok"
		succeed()
	}
	if broken {
		// Break the connection so a cut-off answer cannot look complete.
		panic(http.ErrAbortHandler)
	}
	return answered, nil
}

// upstreamUnreachableViaProxy reports whether a proxy's own reply indicates it
// could not reach the provider (rather than the proxy itself being broken).
func upstreamUnreachableViaProxy(err error, proxy *url.URL) bool {
	var ue *url.Error
	cause := err
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	msg := strings.ToLower(strings.TrimSpace(cause.Error()))
	switch proxy.Scheme {
	case "http", "https":
		switch msg {
		case "bad gateway", "service unavailable", "gateway timeout", "gateway time-out":
			return true
		}
	case "socks5", "socks5h":
		for _, s := range []string{
			"unknown error network unreachable",
			"unknown error host unreachable",
			"unknown error connection refused",
			"unknown error ttl expired",
		} {
			if strings.Contains(msg, s) {
				return true
			}
		}
	}
	return false
}

// pastProxy reports whether a failed request had already got through the proxy's
// tunnel, which makes the failure the provider's: the handshake with the
// provider had begun (the second one, when the proxy itself speaks TLS). A
// certificate that does not verify still counts against the proxy, which may be
// intercepting, unless it has only expired. Ambiguous CONNECT 502/503/504 and
// SOCKS5 unreachable/refused replies return false so another key is tried without
// cooling the model.
func pastProxy(err error, proxy *url.URL, req *http.Request, handshakes int32) bool {
	var cert *tls.CertificateVerificationError
	var invalid x509.CertificateInvalidError
	expired := errors.As(err, &invalid) && invalid.Reason == x509.Expired
	if req.URL.Scheme != "https" || errors.As(err, &cert) && !expired {
		return false
	}
	if proxy.Scheme == "https" {
		return handshakes >= 2
	}
	return handshakes >= 1
}

// noRoomierThan lists the models whose context is no larger than the given one's.
func (rt *Router) noRoomierThan(model string) (ids []string) {
	free, _ := rt.catalog.Free()
	limit := 0
	for _, m := range free {
		if m.ID == model {
			limit = m.Free.MaxContext
		}
	}
	for _, m := range free {
		if m.Free.MaxContext <= limit {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

// tooSmallAfter lists what is not worth asking once model has found a request
// too long: every smaller model, and its own provider's models of the same size.
// Providers count differently, so another one's model of that size is still asked.
func (rt *Router) tooSmallAfter(model string) []string {
	free, _ := rt.catalog.Free()
	i := slices.IndexFunc(free, func(m Model) bool { return m.ID == model })
	if i < 0 {
		return []string{model}
	}
	refused := free[i]
	return slices.DeleteFunc(rt.noRoomierThan(model), func(id string) bool {
		return slices.ContainsFunc(free, func(m Model) bool {
			return m.ID == id && m.Provider != refused.Provider && m.Free.MaxContext == refused.Free.MaxContext
		})
	})
}

// refused handles an error status from the provider.
func (rt *Router) refused(w http.ResponseWriter, c *call, lane string, provider *Provider, siblings []string, resp *http.Response,
	note func(int, string), fail func(int, string, time.Duration, *failure) (verdict, *failure)) (verdict, *failure) {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	code := cmpOr(e.Error.Code, "http_"+strconv.Itoa(resp.StatusCode))
	if len(code) > 64 {
		code = code[:64]
	}
	f := &failure{status: resp.StatusCode, header: resp.Header, body: body, code: code}

	model, keyID, _ := strings.Cut(lane, laneSep)
	// For a turned-away key, the log also keeps what the provider said, which no
	// prompt or reply is part of.
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
		plain := note
		note = func(status int, result string) {
			plain(status, result)
			a := &c.rec.Attempts[len(c.rec.Attempts)-1]
			a.RetryAfter, a.Reason = askedWait(resp.Header), clip(e.Error.Message, 200)
		}
	}
	switch status := resp.StatusCode; {
	case code == "context_length_exceeded" && !c.exact:
		// Our size estimate was too low for this model. One with more room may
		// take it; if none does, the caller gets this answer and can shorten.
		rt.health.Abandon(model)
		note(status, code)
		f.drop = rt.tooSmallAfter(model)
		return skip, f
	case provider.ID == infron && strings.Contains(strings.ToLower(e.Error.Message), "free model daily limit exceeded"):
		rt.health.Abandon(model)
		rt.quota.ExhaustReqs(provider, model, keyID)
		note(status, "daily allowance used")
		f.status, f.code, f.drop, f.body = http.StatusTooManyRequests, "daily_allowance_used", siblings, nil
		f.header = nil
		return skip, f
	case provider.ID == infron && (status == http.StatusPaymentRequired || strings.Contains(strings.ToLower(e.Error.Message), "free model requires team balance")):
		rt.health.Abandon(model)
		rt.limiter.Block(lane, defaultPause, true)
		note(status, "account: "+code)
		slog.Error("provider account rejected", "provider", provider.ID, "status", status, "code", code)
		msg := cmpOr(e.Error.Message, "Infron refused the request (HTTP "+strconv.Itoa(status)+").")
		errBody, _ := json.Marshal(map[string]any{"error": map[string]any{"message": msg, "type": "invalid_request_error", "code": "upstream_account_error", "param": nil}})
		f.status, f.code, f.drop, f.body, f.header = http.StatusBadGateway, "upstream_account_error", siblings, errBody, nil
		if keyID != "" {
			f.drop, f.dropKey = nil, keyID
		}
		return skip, f
	case provider.dailyTokens > 0 && (code == "free_quota_exhausted" || status == http.StatusPaymentRequired):
		rt.health.Abandon(model)
		rt.quota.Exhaust(provider, scoped(provider.ID, keyID))
		note(status, "daily allowance used")
		f.status, f.code, f.drop, f.body = http.StatusTooManyRequests, "daily_allowance_used", siblings, nil
		f.header = nil
		if keyID != "" {
			f.drop, f.dropKey = nil, keyID
		}
		return skip, f
	case provider.dailyReqs > 0 && (code == "free_quota_exhausted" || status == http.StatusPaymentRequired || (code == "free_tier_limit" && askedWait(resp.Header) > 3600)):
		rt.health.Abandon(model)
		rt.quota.ExhaustReqs(provider, model, keyID)
		note(status, "daily allowance used")
		f.status, f.code, f.drop, f.body = http.StatusTooManyRequests, "daily_allowance_used", siblings, nil
		f.header = nil
		if provider.perModelDaily && keyID == "" {
			f.drop = []string{model}
		} else if provider.perModelDaily && keyID != "" {
			f.drop, f.dropKey = nil, lane
		} else if keyID != "" {
			f.drop, f.dropKey = nil, keyID
		}
		return skip, f
	case code == "content_policy_violation":
		rt.health.Abandon(model)
		note(status, code)
		c.rec.Status, c.rec.Outcome = status, code
		writeHeaders(w, resp.Header, model, status)
		w.Write(body)
		return answered, nil
	case status == http.StatusTooManyRequests:
		rt.health.Abandon(model)
		note(status, code)
		busy := e.Error.Code == "free_tier_busy" // this model only
		if keyID != "" && code == "free_tier_concurrency_limit" {
			// Too many at once, not too many: no rest. Wait for this key's other
			// requests if it has any, or else use a different key.
			if rt.limiter.Full(lane) {
				return requeue, f
			}
			f.dropKey = keyID
			return skip, f
		}
		if keyID != "" && !busy {
			// Rest this key for this model and try the next one. The rest outlasts
			// the request, so there is no point in waiting for it.
			// UncensoredLabs names the model when the limit is that model's: "50
			// requests/24h on <model>". The key's other models then have their own.
			if strings.Contains(e.Error.Message, model) {
				rt.limiter.RestModel(lane, retryAfter(resp.Header))
			} else {
				rt.limiter.Rest(lane, retryAfter(resp.Header))
			}
			f.dropKey = lane
			return skip, f
		}
		rt.limiter.Block(lane, retryAfter(resp.Header), !busy)
		if busy && !c.exact {
			f.drop = []string{model}
			return skip, f
		}
		return requeue, f
	case status == http.StatusUnauthorized || status == http.StatusPaymentRequired || status == http.StatusForbidden:
		// About the provider account, not the agent's key: its other models would
		// fail too, but another provider's may work.
		rt.health.Abandon(model)
		note(status, "account: "+code)
		slog.Error("provider account rejected", "provider", provider.ID, "status", status, "code", code)
		f.status, f.code, f.drop = http.StatusBadGateway, "upstream_account_error", siblings
		f.header, f.body = nil, nil
		if keyID != "" { // rest this key and carry on with the others
			rt.limiter.Block(lane, badKeyRest, true)
			f.drop, f.dropKey = nil, keyID
		}
		return skip, f
	case status == http.StatusNotFound:
		if rt.refreshing.CompareAndSwap(false, true) {
			go func() {
				defer rt.refreshing.Store(false)
				if err := rt.Refresh(context.Background()); err != nil {
					slog.Warn("model list refresh failed", "err", err)
				}
			}()
		}
		return fail(status, code, 0, f)
	case status >= 500 || status == http.StatusRequestTimeout:
		var wait time.Duration
		if resp.Header.Get("Retry-After") != "" {
			wait = retryAfter(resp.Header)
		}
		return fail(status, code, wait, f)
	}
	// Anything else is a problem with the request itself.
	rt.health.Abandon(model)
	note(resp.StatusCode, code)
	c.rec.Status, c.rec.Outcome = resp.StatusCode, code
	writeHeaders(w, resp.Header, model, resp.StatusCode)
	w.Write(body)
	return answered, nil
}

func (rt *Router) record(c *call, started time.Time) {
	c.rec.TotalMS = time.Since(started).Milliseconds()
	rt.requests.Write(c.rec)
	rt.usage.Add(c.rec)
}

func retryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(min(max(s, 1), 3600)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(time.Until(t), time.Second), time.Hour)
	}
	return defaultPause
}

// askedWait is the provider's Retry-After in seconds, uncut, or 0 without one.
func askedWait(h http.Header) int {
	v := h.Get("Retry-After")
	if s, err := strconv.Atoi(v); err == nil && s > 0 {
		return s
	}
	if t, err := http.ParseTime(v); err == nil {
		return int(max(0, time.Until(t).Seconds()))
	}
	return 0
}

// clip shortens a message to at most n bytes of whole characters.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(d.Seconds()))))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	typ := "invalid_request_error"
	if status == http.StatusTooManyRequests {
		typ = "rate_limit_error"
	} else if status >= 500 {
		typ = "server_error"
	}
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code, "param": nil}})
}
