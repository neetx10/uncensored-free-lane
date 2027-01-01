package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFiles embed.FS

// versionedPage returns the dashboard page with a hash of its script and style
// sheet in their URLs. Caches in front of the router, such as Cloudflare's, keep
// those files for hours whatever we ask; a new URL after an update gets past them.
func versionedPage(web fs.FS) []byte {
	page, err := fs.ReadFile(web, "index.html")
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"app.js", "style.css"} {
		b, err := fs.ReadFile(web, name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(b)
		page = bytes.Replace(page, []byte(`"`+name+`"`), fmt.Appendf(nil, `"%s?v=%x"`, name, sum[:6]), 1)
	}
	return page
}

const (
	sessionCookie = "freelane_session"
	sessionLife   = 12 * time.Hour
	sessionIdle   = 2 * time.Hour
	maxSessions   = 100
	maxFailures   = 5
	lockout       = 15 * time.Minute
)

type session struct {
	user          string
	hash          string // the password hash at login; a change ends the session
	expires, seen time.Time
}

type attempts struct {
	failures int
	last     time.Time
}

// Sessions live in memory, so a restart signs everyone out.
type Sessions struct {
	mu     sync.Mutex
	byHash map[string]*session
	failed map[string]*attempts // by client address
}

func NewSessions() *Sessions {
	return &Sessions{byHash: map[string]*session{}, failed: map[string]*attempts{}}
}

func (s *Sessions) create(user, hash string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var oldest string
	for k, v := range s.byHash {
		if now.After(v.expires) || now.Sub(v.seen) > sessionIdle {
			delete(s.byHash, k)
		} else if oldest == "" || v.seen.Before(s.byHash[oldest].seen) {
			oldest = k
		}
	}
	if len(s.byHash) >= maxSessions {
		delete(s.byHash, oldest)
	}
	token := randomHex(32)
	s.byHash[hashToken(token)] = &session{user, hash, now.Add(sessionLife), now}
	return token
}

func (s *Sessions) get(token string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.byHash[hashToken(token)]
	if v == nil || time.Now().After(v.expires) || time.Since(v.seen) > sessionIdle {
		return session{}, false
	}
	v.seen = time.Now()
	return *v, true
}

func (s *Sessions) delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byHash, hashToken(token))
}

func (s *Sessions) locked(addr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.failed[addr]
	return a != nil && a.failures >= maxFailures && time.Since(a.last) < lockout
}

// attempt counts before the password is checked, so parallel tries are counted.
func (s *Sessions) attempt(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, a := range s.failed {
		if time.Since(a.last) >= lockout {
			delete(s.failed, k)
		}
	}
	if len(s.failed) >= 10_000 {
		clear(s.failed)
	}
	a := s.failed[addr]
	if a == nil {
		a = &attempts{}
		s.failed[addr] = a
	}
	a.failures, a.last = a.failures+1, time.Now()
}

func (s *Sessions) succeeded(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failed, addr)
}

func (rt *Router) clientAddr(r *http.Request) string {
	if rt.cfg.TrustProxy {
		if v := r.Header.Get("Cf-Connecting-Ip"); v != "" {
			return v
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Handler routes the agent API, the admin API and the dashboard's files.
func (rt *Router) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", rt.healthCheck)
	mux.HandleFunc("GET /v1/models", rt.agentAuth(rt.listModels))
	mux.HandleFunc("GET /v1/models/{id...}", rt.agentAuth(rt.getModel))
	mux.HandleFunc("POST /v1/chat/completions", rt.agentAuth(rt.forward))
	mux.HandleFunc("POST /v1/responses", rt.agentAuth(rt.forward))
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Endpoint is not supported by this router.")
	})

	mux.HandleFunc("POST /admin/api/login", rt.login)
	mux.HandleFunc("GET /admin/api/setup", rt.setupState)
	mux.HandleFunc("POST /admin/api/setup", rt.completeSetup)
	rt.adminRoutes(mux)

	web, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	files, page := http.FileServerFS(web), versionedPage(web)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusNotFound, "not_found", "Endpoint is not supported by this router.")
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		if r.URL.Path == "/" {
			// no-transform keeps Cloudflare from adding its analytics script, which
			// the security policy above would block.
			h.Set("Cache-Control", "no-cache, no-transform")
			http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(page))
			return
		}
		files.ServeHTTP(w, r)
	})
	return noIndex(rt.httpsOnly(mux))
}

// noIndex asks search engines to leave every response out of their results. A
// robots.txt block would not do: a crawler it keeps out never sees this.
func noIndex(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// httpsOnly sends visitors who reached Cloudflare over plain HTTP to HTTPS.
// Requests that come straight to the router, such as over a private network,
// carry no such header and are left alone.
func (rt *Router) httpsOnly(next http.Handler) http.Handler {
	if !rt.cfg.TrustProxy {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cf-Visitor"), `"scheme":"http"`) {
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) healthCheck(w http.ResponseWriter, _ *http.Request) {
	status, code := "ok", http.StatusOK
	st, err := rt.store.View()
	free, _ := rt.catalog.Free()
	switch {
	case err != nil:
		status, code = "data_unreadable", http.StatusServiceUnavailable
	case len(st.SpendStop) > 0:
		status, code = "stopped_by_spend_guard", http.StatusServiceUnavailable
	case len(free) == 0:
		status, code = "no_free_models", http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status})
}

// sameOrigin blocks cross-site form posts: other sites cannot set this header.
func sameOrigin(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Header.Get("X-Requested-With") == "freelane"
}

func (rt *Router) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/admin", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
}

func readInput(w http.ResponseWriter, r *http.Request, v any) bool {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v) == nil
}

// A hash to compare against when the user does not exist, so timing says nothing.
var decoyHash = sync.OnceValue(func() string {
	h, _ := HashPassword(randomHex(16))
	return h
})

func (rt *Router) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password string }
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-site request refused.")
		return
	}
	if !readInput(w, r, &in) {
		writeError(w, http.StatusBadRequest, "invalid_json", "The request body is not valid JSON.")
		return
	}
	addr := rt.clientAddr(r)
	if rt.sessions.locked(addr) {
		writeError(w, http.StatusTooManyRequests, "locked", "Too many failed sign-ins. Try again in 15 minutes.")
		return
	}
	rt.sessions.attempt(addr)
	st, err := rt.store.View()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_unavailable", "The router's data could not be read.")
		return
	}
	user, known := st.Users[in.User]
	hash := user.Hash
	if !known {
		hash = decoyHash()
	}
	if !CheckPassword(hash, in.Password) || !known {
		writeError(w, http.StatusUnauthorized, "bad_login", "Wrong user name or password.")
		return
	}
	rt.sessions.succeeded(addr)
	rt.setCookie(w, r, rt.sessions.create(in.User, user.Hash), int(sessionLife.Seconds()))
	rt.audit.Write(Audit{time.Now(), in.User, "signed in", addr})
	writeJSON(w, http.StatusOK, map[string]any{"user": in.User, "role": user.Role})
}

type adminContext struct {
	w    http.ResponseWriter
	r    *http.Request
	user string
	role Role
	st   *State
}

// httpError carries a status back to the admin handler wrapper.
type httpError struct {
	status int
	msg    string
}

func (e httpError) Error() string { return e.msg }

func bad(msg string) error   { return httpError{http.StatusBadRequest, msg} }
func missing(m string) error { return httpError{http.StatusNotFound, m + " not found"} }

// admin checks the session and role, then turns the result into JSON.
func (rt *Router) admin(min Role, h func(*adminContext) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !sameOrigin(r) {
			writeError(w, http.StatusForbidden, "forbidden", "Cross-site request refused.")
			return
		}
		st, err := rt.store.View()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "state_unavailable", "The router's data could not be read.")
			return
		}
		c := &adminContext{w: w, r: r, st: st}
		if cookie, err := r.Cookie(sessionCookie); err == nil {
			if s, ok := rt.sessions.get(cookie.Value); ok {
				// The role is read now, so changes apply at once.
				if u, ok := st.Users[s.user]; ok && u.Hash == s.hash {
					c.user, c.role = s.user, u.Role
				}
			}
		}
		if c.user == "" {
			writeError(w, http.StatusUnauthorized, "signed_out", "Sign in first.")
			return
		}
		if !c.role.Allows(min) {
			writeError(w, http.StatusForbidden, "forbidden", "Your role does not allow this.")
			return
		}
		out, err := h(c)
		var he httpError
		switch {
		case errors.As(err, &he):
			writeError(w, he.status, "invalid_request", he.msg)
		case err != nil:
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		case out == nil:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusOK, out)
		}
	}
}

// change updates the state and records who did what.
func (rt *Router) change(c *adminContext, action, target string, f func(*State) error) error {
	if err := rt.store.Update(f); err != nil {
		return err
	}
	rt.audit.Write(Audit{time.Now(), c.user, action, target})
	return nil
}

func (rt *Router) adminRoutes(mux *http.ServeMux) {
	handle := func(pattern string, min Role, h func(*adminContext) (any, error)) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.HandleFunc(method+" /admin/api"+path, rt.admin(min, h))
	}

	handle("GET /me", Viewer, func(c *adminContext) (any, error) {
		return map[string]any{"user": c.user, "role": c.role}, nil
	})
	handle("POST /logout", Viewer, func(c *adminContext) (any, error) {
		if cookie, err := c.r.Cookie(sessionCookie); err == nil {
			rt.sessions.delete(cookie.Value)
		}
		rt.setCookie(c.w, c.r, "", -1)
		return nil, nil
	})
	handle("POST /password", Viewer, func(c *adminContext) (any, error) {
		var in struct{ Current, New string }
		if !readInput(c.w, c.r, &in) {
			return nil, bad("invalid input")
		}
		if !CheckPassword(c.st.Users[c.user].Hash, in.Current) {
			return nil, bad("the current password is wrong")
		}
		hash, err := HashPassword(in.New)
		if err != nil {
			return nil, bad(err.Error())
		}
		err = rt.change(c, "changed own password", "", func(st *State) error {
			u := st.Users[c.user]
			u.Hash = hash
			st.Users[c.user] = u
			return nil
		})
		if err == nil {
			rt.setCookie(c.w, c.r, rt.sessions.create(c.user, hash), int(sessionLife.Seconds()))
		}
		return nil, err
	})

	handle("GET /overview", Viewer, rt.overview)
	handle("GET /providers", Viewer, rt.providers)
	handle("GET /logs", Viewer, func(c *adminContext) (any, error) {
		q := c.r.URL.Query()
		agent, model, problems := q.Get("agent"), q.Get("model"), q.Get("errors") == "1"
		out := []Record{}
		scanned := 0
		rt.requests.Read(func(line []byte) bool {
			var rec Record
			if json.Unmarshal(line, &rec) == nil &&
				(agent == "" || rec.Agent == agent) &&
				(model == "" || rec.Model == model) &&
				(!problems || rec.failed() || len(rec.Attempts) > 1) {
				out = append(out, rec)
			}
			scanned++
			return len(out) < 100 && scanned < 20_000
		})
		return out, nil
	})
	handle("GET /usage", Viewer, func(c *adminContext) (any, error) {
		days, err := strconv.Atoi(c.r.URL.Query().Get("days"))
		if err != nil || days < 1 || days > usageDays {
			days = 7
		}
		return rt.usage.Rows(days), nil
	})
	handle("GET /audit", Admin, func(c *adminContext) (any, error) {
		out := []Audit{}
		rt.audit.Read(func(line []byte) bool {
			var a Audit
			if json.Unmarshal(line, &a) == nil {
				out = append(out, a)
			}
			return len(out) < 200
		})
		return out, nil
	})

	rt.agentRoutes(handle)
	rt.modelRoutes(handle)
	rt.keyRoutes(handle)
	rt.userRoutes(handle)
}

func (rt *Router) providers(c *adminContext) (any, error) {
	out := []map[string]any{}
	for _, p := range rt.catalog.list {
		count := 0
		for _, k := range c.st.ProviderKeys {
			if k.Provider == p.ID {
				count++
			}
		}
		watch, watchProblem := rt.balanceStatus(c.st, p)
		out = append(out, map[string]any{
			"balance_watch":      watch,
			"balance_problem":    watchProblem,
			"id":                 p.ID,
			"name":               p.Name,
			"handle":             "#" + p.ID,
			"base_url":           p.base,
			"signup_url":         p.signupURL,
			"key_count":          count,
			"active_key_id":      c.st.Active[p.ID],
			"rotating":           c.st.Rotate[p.ID],
			"spend_stop":         c.st.SpendStop[p.ID],
			"needs_free_confirm": p.tierHeader == "",
			"confirm_text":       p.confirmText,
			"limit_note":         p.limitNote,
			"note":               p.note,
			"daily_tokens":       p.dailyTokens,
			"daily_reqs":         p.dailyReqs,
			"per_model_daily":    p.perModelDaily,
			"reset_hour_utc":     p.resetHourUTC,
		})
	}
	return out, nil
}

func (rt *Router) overview(c *adminContext) (any, error) {
	// Rotating keys have their own limits; make sure they can be shown.
	free, updated := rt.catalog.Free()
	for _, m := range free {
		p := rt.catalog.Get(m.Provider)
		for _, key := range keysFor(c.st, p.ID) {
			rt.ensureLane(m, p, key)
		}
	}
	waiting, limits, accounts := rt.limiter.Status()
	// sum adds up one model's or provider's budget across the keys in use.
	sum := func(from map[string]LimitStatus, name, provider string) (total LimitStatus) {
		for _, key := range keysFor(c.st, provider) {
			s := from[scoped(name, key)]
			total.InFlight += s.InFlight
			total.InWindow += s.InWindow
			total.RPM += s.RPM
			total.Concurrency += s.Concurrency
			total.BlockedSeconds = max(total.BlockedSeconds, s.BlockedSeconds)
		}
		return total
	}
	// rest is how long a key cannot be used for a model. Pauses of a few seconds
	// are not worth showing.
	rest := func(model, provider, key string) int {
		s := max(limits[scoped(model, key)].BlockedSeconds, accounts[scoped(provider, key)].BlockedSeconds)
		if s <= 10 {
			return 0
		}
		return s
	}
	label := func(provider, key string) string {
		id := cmpOr(key, c.st.Active[provider])
		if i := slices.IndexFunc(c.st.ProviderKeys, func(k ProviderKey) bool { return k.ID == id }); i >= 0 {
			return c.st.ProviderKeys[i].Label
		}
		return ""
	}
	// skipped is how long requests still avoid a key because its proxy failed.
	skipped := func(provider, key string) int {
		return int(math.Ceil(rt.proxyRestLeft(keyProxy(c.st, provider, key)).Seconds()))
	}
	// The short pause that comes with such a failure is not a limit.
	proxyPause := func(provider, key string, s int) bool {
		return s <= int(defaultPause.Seconds()) && skipped(provider, key) > 0
	}
	models, resting, skips := []map[string]any{}, []map[string]any{}, []map[string]any{}
	for _, m := range rt.ordered(c.st) {
		// The model itself rests only when every key does, until the first is back.
		first, all := 0, true
		for _, key := range keysFor(c.st, m.Provider) {
			s := rest(m.ID, m.Provider, key)
			if s == 0 {
				all = false
				continue
			}
			if first == 0 || s < first {
				first = s
			}
			if accounts[scoped(m.Provider, key)].BlockedSeconds <= 10 && !proxyPause(m.Provider, key, s) { // not the whole key
				resting = append(resting, map[string]any{"provider": m.Provider, "key": label(m.Provider, key), "model": m.ID, "seconds": s})
			}
		}
		if !all {
			first = 0
		}
		h := rt.health.Snapshot(m.ID)
		p := rt.catalog.Get(m.Provider)
		mDailyReqs, mUsedReqs := 0, 0
		if p != nil && p.perModelDaily && p.dailyReqs > 0 {
			keys := keysFor(c.st, m.Provider)
			mDailyReqs = p.dailyReqs * max(len(keys), 1)
			for _, key := range keys {
				mUsedReqs += rt.quota.UsedReqs(p, m.ID, key)
			}
		}
		models = append(models, map[string]any{
			"id": m.ID, "provider": m.Provider, "enabled": !c.st.Disabled[m.ID],
			"has_key": len(keysFor(c.st, m.Provider)) > 0, "context": m.Free.MaxContext,
			"limits": sum(limits, m.ID, m.Provider), "failures": h.Failures, "last_error": h.LastError,
			"cooldown_seconds": int(max(0, time.Until(h.Until)).Seconds()),
			"resting_seconds":  first,
			"daily_reqs":       mDailyReqs, "used_reqs": mUsedReqs,
		})
	}
	providers := []map[string]any{}
	for _, p := range rt.catalog.list {
		for _, key := range keysFor(c.st, p.ID) {
			if s := accounts[scoped(p.ID, key)].BlockedSeconds; s > 10 && !proxyPause(p.ID, key, s) {
				resting = append(resting, map[string]any{"provider": p.ID, "key": label(p.ID, key), "model": "all models", "seconds": s})
			}
			if s := skipped(p.ID, key); s > 0 {
				skips = append(skips, map[string]any{"provider": p.ID, "key": label(p.ID, key), "seconds": s})
			}
		}
		active, keys := "", keysFor(c.st, p.ID)
		for _, k := range c.st.ProviderKeys {
			if k.ID == c.st.Active[p.ID] {
				active = k.Label
			}
		}
		if c.st.Rotate[p.ID] && len(keys) > 0 {
			active = strconv.Itoa(len(keys)) + " keys in turn"
		}
		used, usedReqs, dailyReqs := 0, 0, 0
		for _, key := range keys {
			used += rt.quota.UsedDay(scoped(p.ID, key), p.resetHourUTC)
			if !p.perModelDaily && !p.sharedDaily && p.dailyReqs > 0 {
				usedReqs += rt.quota.UsedReqs(p, "", key)
			}
		}
		if p.sharedDaily && p.dailyReqs > 0 {
			dailyReqs = p.dailyReqs
			usedReqs = rt.quota.UsedReqs(p, "", "")
		} else if !p.perModelDaily && p.dailyReqs > 0 {
			dailyReqs = p.dailyReqs * max(len(keys), 1)
		}
		providers = append(providers, map[string]any{
			"id": p.ID, "name": p.Name, "active_key": active, "rotate": c.st.Rotate[p.ID],
			"spend_stop": c.st.SpendStop[p.ID], "account": sum(accounts, p.ID, p.ID),
			"daily_tokens": p.dailyTokens * max(len(keys), 1), "used_tokens": used,
			"daily_reqs": dailyReqs, "used_reqs": usedReqs,
			"per_model_daily": p.perModelDaily, "per_model_reqs": p.dailyReqs,
			"reset_hour_utc": p.resetHourUTC,
		})
	}
	names := make([]string, 0, len(c.st.Agents))
	for n := range c.st.Agents {
		names = append(names, n)
	}
	slices.Sort(names)
	agents := []map[string]any{}
	for _, n := range names {
		a := c.st.Agents[n]
		limit := a.HourlyLimit
		if limit <= 0 {
			limit = rt.cfg.HourlyLimit
		}
		agents = append(agents, map[string]any{"name": n, "paused": a.Paused, "last_hour": rt.guard.LastHour(n), "hourly_limit": limit, "created": a.Created})
	}
	var today Counter
	for _, r := range rt.usage.Rows(1) {
		today.Requests += r.Requests
		today.Errors += r.Errors
		today.TokensIn += r.TokensIn
		today.TokensOut += r.TokensOut
	}
	return map[string]any{
		"queued": waiting, "providers": providers, "models": models,
		"agents": agents, "today": today, "models_updated": updated, "resting": resting, "skipped": skips,
	}, nil
}

type handleFunc func(pattern string, min Role, h func(*adminContext) (any, error))

func (rt *Router) agentRoutes(handle handleFunc) {
	handle("POST /agents", Operator, func(c *adminContext) (any, error) {
		var in struct {
			Name        string
			HourlyLimit int `json:"hourly_limit"`
		}
		if !readInput(c.w, c.r, &in) || !nameRE.MatchString(in.Name) {
			return nil, bad("use 1–32 letters, digits, dots, dashes or underscores for the name")
		}
		key := newAgentKey()
		err := rt.change(c, "created agent key", in.Name, func(st *State) error {
			if _, ok := st.Agents[in.Name]; ok {
				return bad("an agent with that name already exists")
			}
			if len(st.Agents) >= 100 {
				return bad("there are too many agents")
			}
			st.Agents[in.Name] = Agent{KeyHash: hashToken(key), HourlyLimit: max(in.HourlyLimit, 0), Created: time.Now()}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": key}, nil
	})
	edit := func(c *adminContext, action string, f func(*Agent)) (any, error) {
		name := c.r.PathValue("name")
		return nil, rt.change(c, action, name, func(st *State) error {
			a, ok := st.Agents[name]
			if !ok {
				return missing("agent")
			}
			f(&a)
			st.Agents[name] = a
			return nil
		})
	}
	handle("POST /agents/{name}/pause", Operator, func(c *adminContext) (any, error) {
		return edit(c, "paused agent", func(a *Agent) { a.Paused = "by " + c.user })
	})
	handle("POST /agents/{name}/resume", Operator, func(c *adminContext) (any, error) {
		rt.guard.Forget(c.r.PathValue("name"))
		return edit(c, "resumed agent", func(a *Agent) { a.Paused = "" })
	})
	handle("POST /agents/{name}/limit", Operator, func(c *adminContext) (any, error) {
		var in struct {
			HourlyLimit int `json:"hourly_limit"`
		}
		if !readInput(c.w, c.r, &in) || in.HourlyLimit < 1 || in.HourlyLimit > maxHourlyLimit {
			return nil, bad("give a limit from 1 to " + strconv.Itoa(maxHourlyLimit) + " requests an hour")
		}
		return edit(c, "set hourly limit to "+strconv.Itoa(in.HourlyLimit), func(a *Agent) { a.HourlyLimit = in.HourlyLimit })
	})
	handle("POST /agents/{name}/rotate", Operator, func(c *adminContext) (any, error) {
		key := newAgentKey()
		if _, err := edit(c, "replaced key", func(a *Agent) { a.KeyHash = hashToken(key) }); err != nil {
			return nil, err
		}
		return map[string]any{"key": key}, nil
	})
	handle("DELETE /agents/{name}", Operator, func(c *adminContext) (any, error) {
		name := c.r.PathValue("name")
		rt.guard.Forget(name)
		return nil, rt.change(c, "removed agent", name, func(st *State) error {
			if _, ok := st.Agents[name]; !ok {
				return missing("agent")
			}
			delete(st.Agents, name)
			return nil
		})
	})
}

func (rt *Router) modelRoutes(handle handleFunc) {
	handle("POST /keys/wake", Operator, func(c *adminContext) (any, error) {
		rt.limiter.Wake("")
		rt.proxyDown.Clear()
		rt.audit.Write(Audit{time.Now(), c.user, "woke resting keys", ""})
		return nil, nil
	})
	handle("POST /keys/proxy/wake", Operator, func(c *adminContext) (any, error) {
		rt.proxyDown.Clear()
		rt.limiter.WakeProxies()
		rt.audit.Write(Audit{time.Now(), c.user, "retried failed proxies", ""})
		return nil, nil
	})
	handle("POST /models/reset", Operator, func(c *adminContext) (any, error) {
		var in struct{ ID string }
		if !readInput(c.w, c.r, &in) || !nameOK(in.ID) {
			return nil, bad("invalid model")
		}
		rt.health.Reset(in.ID)
		rt.limiter.Wake(in.ID)
		free, _ := rt.catalog.Free()
		for _, m := range free {
			if m.ID == in.ID {
				rt.wakeProxies(c.st, m.Provider)
			}
		}
		rt.audit.Write(Audit{time.Now(), c.user, "reset cooldown", in.ID})
		return nil, nil
	})
	handle("POST /models/enable", Admin, func(c *adminContext) (any, error) {
		var in struct {
			ID      string
			Enabled bool
		}
		if !readInput(c.w, c.r, &in) || !nameOK(in.ID) {
			return nil, bad("invalid model")
		}
		action := "turned off model"
		if in.Enabled {
			action = "turned on model"
		}
		return nil, rt.change(c, action, in.ID, func(st *State) error {
			if in.Enabled {
				delete(st.Disabled, in.ID)
			} else {
				st.Disabled[in.ID] = true
			}
			return nil
		})
	})
	handle("POST /models/order", Admin, func(c *adminContext) (any, error) {
		var in struct{ Order []string }
		if !readInput(c.w, c.r, &in) || len(in.Order) > 100 || slices.ContainsFunc(in.Order, func(s string) bool { return !nameOK(s) }) {
			return nil, bad("invalid order")
		}
		return nil, rt.change(c, "changed model order", strings.Join(in.Order, ", "), func(st *State) error {
			st.Order = in.Order
			return nil
		})
	})
	handle("POST /spend-stop/clear", Admin, func(c *adminContext) (any, error) {
		var in struct{ Provider string }
		if !readInput(c.w, c.r, &in) || rt.catalog.Get(in.Provider) == nil {
			return nil, bad("unknown provider")
		}
		return nil, rt.change(c, "cleared spend stop", in.Provider, func(st *State) error {
			delete(st.SpendStop, in.Provider)
			forgetResume(st, in.Provider)
			return nil
		})
	})
}

// Provider keys can be added and removed, but never read back.
const maxKeys = 20 // per provider

const maxHourlyLimit = 100000

func (rt *Router) keyRoutes(handle handleFunc) {
	proxyTestSlots := make(chan struct{}, 4)
	handle("GET /keys", Admin, func(c *adminContext) (any, error) {
		out := []map[string]any{}
		for _, k := range c.st.ProviderKeys {
			out = append(out, map[string]any{"id": k.ID, "label": k.Label, "last4": k.Last4, "added": k.Added,
				"provider": k.Provider, "active": k.ID == c.st.Active[k.Provider], "rotating": c.st.Rotate[k.Provider],
				"proxy": k.ProxyHost})
		}
		return out, nil
	})
	handle("POST /keys", Admin, func(c *adminContext) (any, error) {
		var in struct {
			Provider, Label, Key string
			FreeOnly             bool   `json:"free_only"`
			ProxyURL             string `json:"proxy_url"`
		}
		if !readInput(c.w, c.r, &in) {
			return nil, bad("invalid input")
		}
		in.Key, in.Label = strings.TrimSpace(in.Key), strings.TrimSpace(in.Label)
		if len(in.Key) < 12 || len(in.Key) > 512 || strings.ContainsAny(in.Key, " \r\n\t") {
			return nil, bad("that does not look like an API key")
		}
		if in.Label == "" || len(in.Label) > 48 {
			return nil, bad("give the key a label of up to 48 characters")
		}
		p := rt.catalog.Get(in.Provider)
		if p == nil {
			return nil, bad("unknown provider")
		}
		proxy, err := parseProxyURL(in.ProxyURL)
		if err != nil {
			return nil, bad(err.Error())
		}
		// Replies from such a provider do not say whether they were free.
		if p.tierHeader == "" && !in.FreeOnly {
			return nil, bad("confirm that this key cannot spend money: see the note under the form")
		}
		have := 0
		for _, k := range c.st.ProviderKeys {
			if k.Provider == p.ID {
				have++
			}
		}
		if have >= maxKeys {
			return nil, bad("that provider already has " + strconv.Itoa(maxKeys) + " keys")
		}
		if err := rt.catalog.CheckKey(c.r.Context(), p, in.Key, proxy); err != nil {
			return nil, bad(err.Error())
		}
		id := randomHex(8)
		proxyHost := maskProxyURL(proxy)
		var proxyCipher []byte
		if proxy != nil {
			proxyCipher = rt.vault.Seal(id+":proxy", proxy.String())
		}
		target := in.Label
		if proxyHost != "" {
			target += " via " + proxyHost
		}
		err = rt.change(c, "added provider key", target, func(st *State) error {
			have := 0
			for _, k := range st.ProviderKeys {
				if k.Provider == p.ID {
					have++
				}
			}
			if have >= maxKeys {
				return bad("that provider already has " + strconv.Itoa(maxKeys) + " keys")
			}
			st.ProviderKeys = append(st.ProviderKeys, ProviderKey{ID: id, Provider: p.ID, Label: in.Label,
				Last4: in.Key[len(in.Key)-4:], Cipher: rt.vault.Seal(id, in.Key),
				ProxyHost: proxyHost, ProxyCipher: proxyCipher, Added: time.Now()})
			if st.Active[p.ID] == "" {
				st.Active[p.ID] = id
			}
			return nil
		})
		if err == nil {
			rt.refreshIfEmpty(c.r.Context(), p.ID)
			if p.balancePath != "" {
				rt.checkBalances(c.r.Context()) // the balance to compare with, before first use
			}
		}
		return nil, err
	})
	find := func(st *State, id string) int {
		return slices.IndexFunc(st.ProviderKeys, func(k ProviderKey) bool { return k.ID == id })
	}
	handle("POST /keys/proxy/test", Admin, func(c *adminContext) (any, error) {
		var in struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			ProxyURL string `json:"proxy_url"`
		}
		if !readInput(c.w, c.r, &in) {
			return nil, bad("invalid input")
		}
		var p *Provider
		if in.ID != "" {
			i := find(c.st, in.ID)
			if i < 0 {
				return nil, missing("key")
			}
			p = rt.catalog.Get(c.st.ProviderKeys[i].Provider)
			if strings.TrimSpace(in.ProxyURL) == "" {
				if len(c.st.ProviderKeys[i].ProxyCipher) == 0 {
					return nil, bad("that key has no proxy set")
				}
				raw, err := rt.vault.Open(in.ID+":proxy", c.st.ProviderKeys[i].ProxyCipher)
				if err != nil {
					return nil, err
				}
				in.ProxyURL = raw
			}
		} else {
			p = rt.catalog.Get(in.Provider)
		}
		if p == nil {
			return nil, bad("unknown provider")
		}
		proxy, err := parseProxyURL(in.ProxyURL)
		if err != nil {
			return nil, bad(err.Error())
		}
		if proxy == nil {
			return nil, bad("enter a proxy URL to test")
		}
		select {
		case proxyTestSlots <- struct{}{}:
			defer func() { <-proxyTestSlots }()
		default:
			return nil, httpError{http.StatusTooManyRequests, "too many proxy tests running; try again shortly"}
		}
		status, ms, err := rt.catalog.TestProxy(c.r.Context(), p, proxy)
		if err != nil {
			return nil, bad(err.Error())
		}
		return map[string]any{"ok": true, "status": status, "ms": ms, "proxy": maskProxyURL(proxy)}, nil
	})
	handle("POST /keys/{id}/proxy", Admin, func(c *adminContext) (any, error) {
		id := c.r.PathValue("id")
		i := find(c.st, id)
		if i < 0 {
			return nil, missing("key")
		}
		var in struct {
			ProxyURL string `json:"proxy_url"`
		}
		if !readInput(c.w, c.r, &in) {
			return nil, bad("invalid input")
		}
		proxy, err := parseProxyURL(in.ProxyURL)
		if err != nil {
			return nil, bad(err.Error())
		}
		proxyHost := maskProxyURL(proxy)
		action := "cleared provider key proxy"
		if proxy != nil {
			action = "set provider key proxy"
		}
		target, provider := "", ""
		err = rt.store.Update(func(st *State) error {
			i := find(st, id)
			if i < 0 {
				return missing("key")
			}
			provider = st.ProviderKeys[i].Provider
			target = st.ProviderKeys[i].Label
			if proxy != nil {
				target += " -> " + proxyHost
			}
			st.ProviderKeys[i].ProxyHost = proxyHost
			if proxy != nil {
				st.ProviderKeys[i].ProxyCipher = rt.vault.Seal(id+":proxy", proxy.String())
			} else {
				st.ProviderKeys[i].ProxyCipher = nil
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		rt.limiter.WakeProxies(scoped(provider, id), provider)
		rt.audit.Write(Audit{time.Now(), c.user, action, target})
		return map[string]any{"proxy": proxyHost}, nil
	})
	handle("POST /keys/rotation", Admin, func(c *adminContext) (any, error) {
		var in struct {
			Provider string
			On       bool
		}
		if !readInput(c.w, c.r, &in) || rt.catalog.Get(in.Provider) == nil {
			return nil, bad("unknown provider")
		}
		action := "turned key rotation off"
		if in.On {
			action = "turned key rotation on"
		}
		err := rt.change(c, action, in.Provider, func(st *State) error {
			st.Rotate[in.Provider] = in.On
			return nil
		})
		if err == nil && in.On {
			rt.refreshIfEmpty(c.r.Context(), in.Provider)
		}
		return nil, err
	})
	handle("POST /keys/{id}/activate", Admin, func(c *adminContext) (any, error) {
		id := c.r.PathValue("id")
		i := find(c.st, id)
		if i < 0 {
			return nil, missing("key")
		}
		err := rt.change(c, "switched active provider key", c.st.ProviderKeys[i].Label, func(st *State) error {
			i := find(st, id)
			if i < 0 {
				return missing("key")
			}
			st.Active[st.ProviderKeys[i].Provider] = id
			return nil
		})
		if err == nil {
			rt.refreshIfEmpty(c.r.Context(), c.st.ProviderKeys[i].Provider)
		}
		return nil, err
	})
	handle("DELETE /keys/{id}", Admin, func(c *adminContext) (any, error) {
		id := c.r.PathValue("id")
		i := find(c.st, id)
		if i < 0 {
			return nil, missing("key")
		}
		return nil, rt.change(c, "removed provider key", c.st.ProviderKeys[i].Label, func(st *State) error {
			if i := find(st, id); i >= 0 {
				p := st.ProviderKeys[i].Provider
				// Its balance can no longer be read, so a stop stays.
				forgetResume(st, p)
				if why := st.SpendStop[p]; why != "" {
					st.SpendStop[p] = strings.TrimSuffix(why, restartsItself)
				}
				st.ProviderKeys = slices.Delete(st.ProviderKeys, i, i+1)
				if st.Active[p] == id {
					delete(st.Active, p) // never switch accounts automatically
				}
			}
			return nil
		})
	})
}

// The unified key is the one key a deployment gets at setup, for any client.
// It is stored like an agent, so it can be paused, limited and replaced.
const unifiedAgent, unifiedHourlyLimit = "unified", 1000

func newAgentKey() string { return "fl_" + randomHex(24) }

// EnsureUnifiedKey creates the unified key if the deployment has none, and
// returns it; it cannot be read again later.
func EnsureUnifiedKey(st *State) string {
	if _, ok := st.Agents[unifiedAgent]; ok {
		return ""
	}
	key := newAgentKey()
	st.Agents[unifiedAgent] = Agent{KeyHash: hashToken(key), HourlyLimit: unifiedHourlyLimit, Created: time.Now()}
	return key
}

var errLastAdmin = bad("there must always be at least one admin")

func admins(st *State) (n int) {
	for _, u := range st.Users {
		if u.Role == Admin {
			n++
		}
	}
	return n
}

// SaveUser creates a user or changes their role and password. An empty password
// keeps the current one.
func SaveUser(st *State, name string, role Role, hash string) error {
	u, exists := st.Users[name]
	if !nameRE.MatchString(name) {
		return bad("use 1–32 letters, digits, dots, dashes or underscores for the name")
	}
	if role.rank() < 0 {
		return bad("the role must be admin, operator or viewer")
	}
	if !exists && hash == "" {
		return bad("a new user needs a password")
	}
	if len(st.Users) >= 50 && !exists {
		return bad("there are too many users")
	}
	if exists && u.Role == Admin && role != Admin && admins(st) <= 1 {
		return errLastAdmin
	}
	u.Role = role
	if hash != "" {
		u.Hash = hash
	}
	st.Users[name] = u
	return nil
}

func (rt *Router) userRoutes(handle handleFunc) {
	handle("GET /users", Admin, func(c *adminContext) (any, error) {
		out := []map[string]any{}
		for n, u := range c.st.Users {
			out = append(out, map[string]any{"name": n, "role": u.Role})
		}
		slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
		return out, nil
	})
	handle("POST /users", Admin, func(c *adminContext) (any, error) {
		var in struct {
			Name, Password string
			Role           Role
		}
		if !readInput(c.w, c.r, &in) {
			return nil, bad("invalid input")
		}
		hash := ""
		if in.Password != "" {
			var err error
			if hash, err = HashPassword(in.Password); err != nil {
				return nil, bad(err.Error())
			}
		}
		return nil, rt.change(c, "saved user as "+string(in.Role), in.Name, func(st *State) error {
			return SaveUser(st, in.Name, in.Role, hash)
		})
	})
	handle("DELETE /users/{name}", Admin, func(c *adminContext) (any, error) {
		name := c.r.PathValue("name")
		return nil, rt.change(c, "removed user", name, func(st *State) error {
			u, ok := st.Users[name]
			if !ok {
				return missing("user")
			}
			if u.Role == Admin && admins(st) <= 1 {
				return errLastAdmin
			}
			delete(st.Users, name)
			return nil
		})
	})
}
