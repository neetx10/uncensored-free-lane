package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rotating gives a provider more keys and turns rotation on. The fixture's own
// key shows up as "main".
func rotating(f *fixture, provider string, extra ...string) *fixture {
	base := providerKey
	if provider == inferway {
		base = inferwayKey
	}
	err := f.rt.store.Update(func(st *State) error {
		for _, id := range extra {
			st.ProviderKeys = append(st.ProviderKeys, ProviderKey{ID: id, Provider: provider, Label: id, Cipher: f.rt.vault.Seal(id, base+"_"+id)})
		}
		st.Rotate[provider] = true
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return f
}

func (f *fixture) used() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := strings.Join(f.keys, ",")
	f.keys = nil
	return s
}

func TestRotationIsOffByDefault(t *testing.T) {
	f := setup(t, always)
	rotating(f, uncensoredLabs, "k3")
	f.rt.store.Update(func(st *State) error { delete(st.Rotate, uncensoredLabs); return nil })
	for range 4 {
		f.chat("a")
	}
	want(t, "only the active key", f.used(), "main,main,main,main")
}

func TestRotationTakesKeysInTurn(t *testing.T) {
	f := rotating(setup(t, always), uncensoredLabs, "k3", "k4")
	for range 6 {
		f.chat("auto-free")
	}
	want(t, "keys", f.used(), "main,k3,k4,main,k3,k4")
	want(t, "model order unchanged", f.sent(), strings.TrimSuffix(strings.Repeat("a:free,", 6), ","))
	log := f.records() // newest first
	want(t, "log names the key", log[len(log)-1].Attempts[0].Key, "main")
}

// Each provider rotates only its own keys; the fake provider fails the test if a
// key reaches the wrong one.
func TestRotationStaysWithinAProvider(t *testing.T) {
	f := both(setup(t, always))
	rotating(f, uncensoredLabs, "k3")
	rotating(f, inferway, "k4")
	for range 2 {
		f.chat("a")
		f.chat(iwModel)
		f.chat("a")
		f.chat(iwModel)
	}
	got := strings.Split(f.used(), ",")
	want(t, "uncensoredlabs", []string{got[0], got[2], got[4], got[6]}, []string{"main", "k3", "main", "k3"})
	want(t, "inferway", []string{got[1], got[3], got[5], got[7]}, []string{"main", "k4", "main", "k4"})
}

// Each key brings its own two requests at once.
func TestRotationAddsConcurrency(t *testing.T) {
	for _, c := range []struct {
		extra  []string
		atOnce int
	}{{nil, 2}, {[]string{"k3"}, 4}, {[]string{"k3", "k4", "k5"}, 8}} {
		arrived, release := make(chan struct{}, 32), make(chan struct{})
		f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
			arrived <- struct{}{}
			<-release
			ok(w)
		}, func(cfg *Config) { cfg.SharedLimit = true })
		if c.extra != nil {
			rotating(f, uncensoredLabs, c.extra...)
		}
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, body := f.do("POST", "/v1/chat/completions", fmt.Sprintf(`{"model":"auto-free","messages":[{"role":"user","content":"n%d"}]}`, i))
				if resp.StatusCode != 200 {
					t.Errorf("status %d %s", resp.StatusCode, body)
				}
			}()
		}
		running := 0
		for waiting := true; waiting; {
			select {
			case <-arrived:
				running++
			case <-time.After(500 * time.Millisecond):
				waiting = false
			}
		}
		want(t, fmt.Sprint(1+len(c.extra), " keys at once"), running, c.atOnce)
		close(release)
		wg.Wait()
	}
}

func limitMain(status int, code string) reply {
	return func(w http.ResponseWriter, r *http.Request, _ string, _ int) {
		if r.Header.Get("Authorization") == "Bearer "+providerKey {
			fail(w, status, code, "1")
			return
		}
		ok(w)
	}
}

func TestRotationMovesOnFromALimitedKey(t *testing.T) {
	shared := func(cfg *Config) { cfg.SharedLimit = true } // as deployed: one budget per key
	f := rotating(setup(t, limitMain(429, "rate_limit_exceeded"), shared), uncensoredLabs, "k3")
	resp, _ := f.chat("a")
	want(t, "answered by the other key", resp.StatusCode, 200)
	want(t, "tried", f.used(), "main,k3")
	f.chat("a")
	want(t, "the limited key rests for that model", f.used(), "k3")
	_, lanes, accounts := f.rt.limiter.Status()
	want(t, "for at least 90s", lanes["a#k1"].BlockedSeconds >= 89, true)
	want(t, "but not for the others yet", accounts["uncensoredlabs#k1"].BlockedSeconds, 0)
	f.chat("b")
	want(t, "another model tries it", f.used(), "main,k3")
	f.chat("c")
	want(t, "refused twice, the whole key rests", f.used(), "k3")
	_, _, accounts = f.rt.limiter.Status()
	want(t, "the key", accounts["uncensoredlabs#k1"].BlockedSeconds >= 89, true)
	want(t, "not a model failure", f.rt.health.Snapshot("a").Failures, 0)
}

// However many keys are limited, a request tries each once and reaches a good one.
func TestRotationTriesEveryKeyOnce(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, r *http.Request, _ string, _ int) {
		if !strings.HasSuffix(r.Header.Get("Authorization"), "_k9") {
			fail(w, 429, "rate_limit_exceeded", "")
			return
		}
		ok(w)
	})
	rotating(f, uncensoredLabs, "k3", "k4", "k5", "k6", "k7", "k8", "k9")
	resp, _ := f.chat("a")
	want(t, "status", resp.StatusCode, 200)
	want(t, "tried", f.used(), "main,k3,k4,k5,k6,k7,k8,k9")
}

func TestRotationWhenEveryKeyIsLimited(t *testing.T) {
	answer := func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == iwModel {
			ok(w)
			return
		}
		fail(w, 429, "rate_limit_exceeded", "")
	}
	f := rotating(setup(t, answer), uncensoredLabs, "k3")
	start := time.Now()
	resp, _ := f.chat("a")
	want(t, "status", resp.StatusCode, 429)
	want(t, "each tried once", f.used(), "main,k3")
	want(t, "without waiting", time.Since(start) < time.Second, true)

	shared := func(cfg *Config) { cfg.SharedLimit = true }
	f = rotating(both(setup(t, answer, shared)), uncensoredLabs, "k3")
	resp, _ = f.chat("auto-free")
	want(t, "the other provider takes over", resp.StatusCode, 200)
	// Each key is refused on two models, which rests it: c is not asked.
	want(t, "tried", f.sent(), "a:free,a:free,b:free,b:free,"+iwModel)
}

func TestRotationSkipsARejectedKey(t *testing.T) {
	f := rotating(setup(t, limitMain(401, "invalid_api_key")), uncensoredLabs, "k3")
	for range 3 {
		resp, _ := f.chat("a")
		want(t, "status", resp.StatusCode, 200)
	}
	want(t, "tried once, then left alone", f.used(), "main,k3,k3,k3")
}

func TestRotationCountsAllowancePerKey(t *testing.T) {
	f := rotating(both(setup(t, always)), inferway, "k4")
	f.rt.quota.add(scoped(inferway, "k2"), inferwayDailyTokens)
	for range 2 {
		resp, _ := f.chat(iwModel)
		want(t, "status", resp.StatusCode, 200)
	}
	want(t, "only the key with tokens left", f.used(), "k4,k4")
	want(t, "counted against it", f.rt.quota.Used(scoped(inferway, "k4")), 2*(7+3*inferwayOutputCost))
	f.rt.quota.add(scoped(inferway, "k4"), inferwayDailyTokens)
	resp, body := f.chat(iwModel)
	want(t, "status", resp.StatusCode, 429)
	want(t, "code", strings.Contains(body, "daily_allowance_used"), true)
}

func TestKeyRestsGrow(t *testing.T) {
	l := NewLimiter(time.Minute, 5)
	l.Ensure("m#k", "p#k", 10, 2, 10, 2)
	rest := func(wait time.Duration) time.Duration {
		l.Rest("m#k", wait)
		l.mu.Lock()
		defer l.mu.Unlock()
		return time.Until(l.models["m#k"].blockedUntil).Round(time.Second)
	}
	over := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.models["m#k"].blockedUntil = time.Now().Add(-time.Second)
		l.models["m#k"].limitedUntil = l.models["m#k"].blockedUntil
	}
	want(t, "first", rest(time.Second), 90*time.Second)
	want(t, "a second reply to the same burst", rest(time.Second), 90*time.Second)
	for _, expect := range []time.Duration{3 * time.Minute, 10 * time.Minute, 10 * time.Minute} {
		over()
		want(t, "again", rest(time.Second), expect)
	}
	over()
	l.Recovered("m#k")
	want(t, "after an answer", rest(time.Second), 90*time.Second)
	over()
	want(t, "the provider asks for longer", rest(time.Hour), time.Hour)
}

func TestRotationSwitchAndKeyLimit(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	for i := 1; i < maxKeys; i++ {
		status, body := admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"n%d","key":"ul_test_provider_key_%04d"}`, i, i))
		want(t, "add "+body, status, 200)
	}
	status, _ := admin.call("POST", "/keys", `{"provider":"uncensoredlabs","label":"one more","key":"ul_test_provider_key_9999"}`)
	want(t, "over the limit", status, 400)

	status, _ = admin.call("POST", "/keys/rotation", `{"provider":"nobody","on":true}`)
	want(t, "unknown provider", status, 400)
	status, _ = admin.call("POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":true}`)
	want(t, "on", status, 200)
	_, body := admin.call("GET", "/overview", "")
	want(t, "overview "+body, strings.Contains(body, `"active_key":"20 keys in turn"`), true)
	want(t, "limits add up", strings.Contains(body, `"rpm":2000`), true)
	_, body = admin.call("GET", "/audit", "")
	want(t, "audited", strings.Contains(body, "turned key rotation on"), true)
	admin.call("POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":false}`)
	_, body = admin.call("GET", "/overview", "")
	want(t, "off again", strings.Contains(body, `"active_key":"main"`), true)
}

// A key running as much as the provider allows is used again as soon as one of
// its requests finishes.
func TestBusyKeyWaitsInsteadOfResting(t *testing.T) {
	var running, sent atomic.Int32
	started, release := make(chan struct{}, 4), make(chan struct{})
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
		sent.Add(1)
		if running.Add(1) > 1 { // this provider runs one at a time
			running.Add(-1)
			fail(w, 429, "free_tier_concurrency_limit", "")
			return
		}
		started <- struct{}{}
		<-release
		running.Add(-1)
		ok(w)
	}, func(cfg *Config) { cfg.SharedLimit = true })
	rotating(f, uncensoredLabs)
	status := make(chan int, 2)
	ask := func(q string) {
		resp, _ := f.do("POST", "/v1/chat/completions", `{"model":"a","messages":[{"role":"user","content":"`+q+`"}]}`)
		status <- resp.StatusCode
	}
	go ask("first")
	<-started
	go ask("second")
	time.Sleep(300 * time.Millisecond)
	want(t, "the second is refused once, then waits", sent.Load(), 2)
	_, _, accounts := f.rt.limiter.Status()
	want(t, "no rest", accounts["uncensoredlabs#k1"].BlockedSeconds, 0)
	close(release)
	want(t, "first", <-status, 200)
	want(t, "second", <-status, 200)
	want(t, "sent", sent.Load(), 3)
}

// With nothing else running on the key, something outside the router is using it:
// pause it briefly and take another.
func TestKeyInUseElsewhereIsPassedOver(t *testing.T) {
	f := rotating(setup(t, limitMain(429, "free_tier_concurrency_limit"),
		func(cfg *Config) { cfg.SharedLimit = true }), uncensoredLabs, "k3")
	resp, _ := f.chat("a")
	want(t, "status", resp.StatusCode, 200)
	want(t, "tried", f.used(), "main,k3")
	_, _, accounts := f.rt.limiter.Status()
	want(t, "only a short pause", accounts["uncensoredlabs#k1"].BlockedSeconds <= 5, true)
}

func TestLimitAtOnceIsForgotten(t *testing.T) {
	l := NewLimiter(time.Minute, 5)
	l.Ensure("m#k", "p#k", 100, 3, 100, 3)
	take := func() (func(), bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, release, err := l.Acquire(ctx, "one", []string{"m#k"}, false)
		return release, err == nil
	}
	a, _ := take()
	b, _ := take()
	want(t, "others are running", l.Full("m#k"), true)
	b() // the refused request
	_, got := take()
	want(t, "held at one", got, false)
	a()
	a, got = take()
	want(t, "free again once it finishes", got, true)
	a()
	a, got = take()
	want(t, "an idle key still takes one", got, true)
	_, got = take()
	want(t, "but remembers the limit", got, false)
	l.mu.Lock()
	l.accounts["p#k"].heldUntil = time.Now().Add(-time.Second) // a minute later
	l.mu.Unlock()
	c, got := take()
	want(t, "then tries more again", got, true)
	a()
	c()
}

func TestRestingKeysCanBeWoken(t *testing.T) {
	l := NewLimiter(time.Minute, 5)
	for _, lane := range []string{"m#k", "n#k", "o#k"} {
		l.Ensure(lane, "p#k", 10, 2, 10, 2)
	}
	all := []string{"m#k", "n#k", "o#k"}
	l.Rest("m#k", time.Hour)
	want(t, "only that model", strings.Join(l.Open(all, time.Now()), " "), "n#k o#k")
	want(t, "open again for one who can wait", len(l.Open(all, time.Now().Add(2*time.Hour))), 3)
	l.Rest("n#k", time.Second)
	want(t, "a second model rests the key", len(l.Open(all, time.Now())), 0)
	l.Wake("m")
	want(t, "waking a model frees it and its key", strings.Join(l.Open(all, time.Now()), " "), "m#k o#k")
	l.Wake("")
	want(t, "waking all", len(l.Open(all, time.Now())), 3)
}

// Waiting out a long rest would only time out, so the answer comes at once.
func TestEverythingRestingAnswersAtOnce(t *testing.T) {
	f := rotating(setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
		w.Header().Set("Retry-After", "1800")
		w.WriteHeader(429)
		io.WriteString(w, `{"error":{"code":"free_tier_rate_limit","message":"Hourly free limit reached."}}`)
	}), uncensoredLabs, "k3")
	f.chat("a")
	first := f.records()[0].Attempts[0]
	want(t, "the wait asked for is logged", first.RetryAfter, 1800)
	want(t, "and the reason", first.Reason, "Hourly free limit reached.")
	f.used()

	start := time.Now()
	resp, body := f.chat("a")
	want(t, "status", resp.StatusCode, 429)
	want(t, "code", strings.Contains(body, `"code":"keys_resting"`), true)
	want(t, "at once", time.Since(start) < time.Second, true)
	want(t, "says when", resp.Header.Get("Retry-After") != "", true)
	want(t, "nothing sent", f.used(), "")

	op := signIn(t, f, "op", Operator)
	_, overview := op.call("GET", "/overview", "")
	want(t, "the dashboard lists them "+overview, strings.Contains(overview, `"key":"k3","model":"a"`), true)
	status, _ := op.call("POST", "/keys/wake", "{}")
	want(t, "wake", status, 200)
	f.chat("a")
	want(t, "tried again", f.used(), "main,k3")

	status, _ = signIn(t, f, "view", Viewer).call("POST", "/keys/wake", "{}")
	want(t, "not for viewers", status, 403)
}

// A daily limit that names its model leaves the key's other models in use.
func TestAModelsOwnLimitDoesNotRestTheKey(t *testing.T) {
	f := rotating(setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == "c" {
			ok(w)
			return
		}
		w.WriteHeader(429)
		io.WriteString(w, `{"error":{"code":"free_tier_rate_limit","message":"Daily free mode limit reached (50 requests/24h on `+m+`)."}}`)
	}, func(cfg *Config) { cfg.SharedLimit = true }), uncensoredLabs, "k3")
	f.chat("a")
	f.chat("b")
	f.used()
	resp, _ := f.chat("c")
	want(t, "c still has its own allowance", resp.StatusCode, 200)
}
