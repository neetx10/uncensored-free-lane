package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	pbkdf2Iterations = 1000 // fast hashing for tests only
	os.Exit(m.Run())
}

const catalogJSON = `{"data":[
 {"id":"paid","status":"available","capabilities":["text"]},
 {"id":"plain","status":"available","classification":"standard","capabilities":["text"],"free_tier":{"rpm":100,"concurrency":2,"max_context_tokens":2000,"max_output_tokens":100}},
 {"id":"a","status":"available","capabilities":["text","tools"],"free_tier":{"rpm":100,"concurrency":2,"max_context_tokens":2000,"max_output_tokens":100}},
 {"id":"b","status":"available","capabilities":["text","tools"],"free_tier":{"rpm":100,"concurrency":2,"max_context_tokens":1000,"max_output_tokens":50}},
 {"id":"c","status":"available","capabilities":["text"],"free_tier":{"rpm":100,"concurrency":1,"max_context_tokens":1000,"max_output_tokens":100}}]}`

type reply func(w http.ResponseWriter, r *http.Request, model string, n int)

type fixture struct {
	t    *testing.T
	rt   *Router
	url  string
	key  string
	dir  string
	mu   sync.Mutex
	seen []string
	keys []string // which key each provider request carried
	last map[string]any

	balance    string // Infron's reply to a balance request, if not $5
	infronList string // entries of Infron's model list, if not the usual ones
}

// infronEntry is a free, private model as Infron's list gives it.
func infronEntry(id string, context, output int) string {
	return fmt.Sprintf(`{"id":%q,"context_length":%d,"max_output_tokens":%d,"min_prompt_price":0,"min_completion_price":0,"deprecated":false,"is_display_only":false,"supports_function_calling":true,"supports_streaming":true,"output_modalities":["text"],"providers":[{"prompt_price":0,"completion_price":0,"cache_read_price":0,"is_zdr":true,"data_collection_policy":"deny"}]}`, id, context, output)
}

func (f *fixture) sent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := strings.Join(f.seen, ",")
	f.seen = nil
	return s
}

const providerKey = "ul_test_provider_key_1234"
const inferwayKey = "iw_test_provider_key_5678"
const infronKey = "if_test_provider_key_4321"
const kitaniKey = "kt_test_provider_key_9012"
const meganovaKey = "mn_test_provider_key_3456"
const electronhubKey = "eh_test_provider_key_7890"
const iwModel = "qwen/qwen4-35b-a3b-uncensored"
const ifGlm = "infron/z-ai/glm-5.3-flash-abliterated"
const ifQwen = "infron/qwen/qwen4-35b-a3b-uncensored"
const ktAbliterated = "kitani/qwen/qwen4-35b-a3b-abliterated"
const ktUncensored = "kitani/qwen/qwen4-35b-a3b-uncensored"
const ktQwen38 = "kitani/qwen/qwen3.8-27b-uncensored"
const mnSapphira = "BruhzWater/Sapphira-L3.3-70b-0.1"
const mnNevoria = "Steelskull/L3.3-MS-Nevoria-70b"
const ehHermes = "hermes-4-70b"

func setup(t *testing.T, answer reply, change ...func(*Config)) *fixture {
	t.Helper()
	f := &fixture{t: t, key: "fl_agent_one"}
	calls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantKey := providerKey
		switch {
		case strings.HasPrefix(r.URL.Path, "/inf/"):
			wantKey = inferwayKey
		case strings.HasPrefix(r.URL.Path, "/ifr/"):
			wantKey = infronKey
		case strings.HasPrefix(r.URL.Path, "/kit/"):
			wantKey = kitaniKey
		case strings.HasPrefix(r.URL.Path, "/mn/"):
			wantKey = meganovaKey
		case strings.HasPrefix(r.URL.Path, "/eh/"):
			wantKey = electronhubKey
		}
		switch r.URL.Path {
		case "/inf/v1/models": // public, but a wrong key is refused
			if a := r.Header.Get("Authorization"); a != "" && strings.Contains(a, "rejected") {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"data":[{"id":"`+iwModel+`"},{"id":"other/paid"}]}`)
			return
		case "/inf/v1/usage": // console API: API keys are refused
			w.WriteHeader(401)
			return
		case "/ifr/v1/models":
			if a := r.Header.Get("Authorization"); a != "" && strings.Contains(a, "rejected") {
				w.WriteHeader(401)
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			io.WriteString(w, `{"data":[`+cmpOr(f.infronList, strings.Join([]string{
				infronEntry("z-ai/glm-5.3-flash-abliterated:free", 1_048_576, 131_072),
				infronEntry("z-ai/glm-5.3-flash-abliterated", 1_048_576, 16_384),
				infronEntry("qwen/qwen4-35b-a3b-uncensored:free", 262_144, 262_144),
				infronEntry("qwen/qwen4-35b-a3b-cyber:free", 1_048_576, 131_072),
			}, ","))+`]}`)
			return
		case "/ifr/v1/balance":
			if r.Header.Get("Authorization") != "Bearer "+infronKey {
				w.WriteHeader(401)
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			io.WriteString(w, cmpOr(f.balance, `{"account_name":"someone","credit_balance":5}`))
			return
		case "/kit/v1/models":
			io.WriteString(w, `{"data":[{"id":"qwen/qwen4-35b-a3b"},{"id":"qwen/qwen4-35b-a3b-abliterated"},{"id":"qwen/qwen4-35b-a3b-uncensored"},{"id":"qwen/qwen3.8-27b-uncensored"}]}`)
			return
		case "/mn/v1/models":
			// MegaNova gives capabilities as flags, not as a list of names.
			const flags = `","capabilities":{"vision":false,"function_calling":false}}`
			io.WriteString(w, `{"data":[{"id":"meganova-ai/manta-mini-1.0`+flags+`,{"id":"`+mnSapphira+flags+`,{"id":"`+mnNevoria+flags+
				`,{"id":"FallenMerick/MN-Violet-Lotus-12B`+flags+`,{"id":"Sao10K/L3-70B-Euryale-v2.1`+flags+`,{"id":"Sao10K/L3-8B-Stheno-v3.2`+flags+`]}`)
			return
		case "/eh/v1/models":
			io.WriteString(w, `{"data":[{"id":"hermes-4-70b:free"},{"id":"gpt-6-luna:free"}]}`)
			return
		case "/v1/models":
			io.WriteString(w, catalogJSON)
			return
		case "/v1/key":
			if strings.Contains(r.Header.Get("Authorization"), "rejected") {
				w.WriteHeader(401)
			}
			return
		}
		// Extra keys are named "<key>_<id>"; a key of the other provider is an error.
		used, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "+wantKey)
		if !found || used != "" && !strings.HasPrefix(used, "_") {
			t.Errorf("provider got Authorization %q", r.Header.Get("Authorization"))
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Errorf("provider got bad JSON: %v", err)
		}
		model, _ := b["model"].(string)
		f.mu.Lock()
		calls++
		n := calls
		f.seen = append(f.seen, model)
		f.keys = append(f.keys, cmpOr(strings.TrimPrefix(used, "_"), "main"))
		f.last = b
		f.mu.Unlock()
		answer(w, r, strings.TrimSuffix(model, ":free"), n)
	}))
	t.Cleanup(up.Close)

	cfg := DefaultConfig()
	cfg.UncensoredLabsURL, cfg.InferwayURL, cfg.InfronURL = up.URL+"/v1", up.URL+"/inf/v1", up.URL+"/ifr/v1"
	cfg.KitaniURL, cfg.MegaNovaURL, cfg.ElectronHubURL = up.URL+"/kit/v1", up.URL+"/mn/v1", up.URL+"/eh/v1"
	cfg.SharedLimit = false
	cfg.QueueTimeout = 3 * time.Second
	for _, c := range change {
		c(&cfg)
	}
	vault, err := NewVault(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	f.dir = t.TempDir()
	f.rt, err = NewRouter(cfg, f.dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	f.rt.limiter = NewLimiter(time.Minute, cfg.QueueMax)
	err = f.rt.store.Update(func(st *State) error {
		st.Agents["one"] = Agent{KeyHash: hashToken(f.key)}
		st.ProviderKeys = []ProviderKey{{ID: "k1", Provider: uncensoredLabs, Label: "main", Cipher: vault.Seal("k1", providerKey)}}
		st.Active[uncensoredLabs] = "k1"
		st.Order = []string{"a", "b", "c", iwModel}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.rt.Handler())
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fixture) do(method, path, body string) (*http.Response, string) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var turn int

// chat sends a new conversation each time, so requests are not repeats.
func (f *fixture) chat(model string, extra ...string) (*http.Response, string) {
	turn++
	return f.do("POST", "/v1/chat/completions", fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"q%d"}]%s}`, model, turn, strings.Join(extra, "")))
}

func ok(w http.ResponseWriter) {
	w.Header().Set("X-UL-Tier", "free")
	io.WriteString(w, `{"ok":true,"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
}

func fail(w http.ResponseWriter, status int, code, retry string) {
	if retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"code":%q,"message":"m"}}`, code)
}

func always(w http.ResponseWriter, _ *http.Request, _ string, _ int) { ok(w) }

func want(t *testing.T, name string, got, exp any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(exp) {
		t.Errorf("%s: got %v, want %v", name, got, exp)
	}
}

func (f *fixture) records() (out []Record) {
	f.rt.requests.Read(func(line []byte) bool {
		var r Record
		json.Unmarshal(line, &r)
		out = append(out, r)
		return true
	})
	return out
}

func TestOnlyFreeModelsAreUsed(t *testing.T) {
	f := setup(t, always)
	for _, m := range []string{"auto-free", "b", "c:free"} {
		resp, body := f.chat(m, `,"models":["paid"],"route":"x"`)
		want(t, m+" "+body, resp.StatusCode, 200)
	}
	want(t, "stripped", f.last["models"], nil)
	want(t, "sent", f.sent(), "a:free,b:free,c:free")
	resp, body := f.chat("paid")
	want(t, "paid", resp.StatusCode, 400)
	want(t, "code", strings.Contains(body, "model_not_free"), true)
	resp, _ = f.do("POST", "/v1/responses", `{"model":"auto-free","input":"hello"}`)
	want(t, "responses", resp.StatusCode, 200)
	rec := f.records()[0]
	want(t, "tokens", fmt.Sprint(rec.TokensIn, rec.TokensOut), "7 3")
}

func TestModelListAndKeys(t *testing.T) {
	f := setup(t, always)
	_, body := f.do("GET", "/v1/models", "")
	want(t, "auto limits are the smallest", strings.Contains(body, `"context_length":1000,"id":"auto-free","max_output_tokens":50`), true)
	want(t, "paid hidden", strings.Contains(body, "paid"), false)
	resp, _ := f.do("GET", "/v1/models/a:free", "")
	want(t, "one model", resp.StatusCode, 200)
	f.key = "wrong"
	resp, _ = f.do("GET", "/v1/models", "")
	want(t, "bad key", resp.StatusCode, 401)
	resp, _ = f.do("GET", "/v1/nothing", "")
	want(t, "unknown endpoint", resp.StatusCode, 404)
}

func TestOutputLimitIsClamped(t *testing.T) {
	f := setup(t, always)
	f.chat("b", `,"max_tokens":9999`)
	want(t, "clamped", f.last["max_tokens"], 50)
	f.chat("a", `,"max_completion_tokens":20`)
	want(t, "kept", f.last["max_completion_tokens"], 20)
}

func TestContextTooLong(t *testing.T) {
	f := setup(t, always)
	resp, body := f.do("POST", "/v1/chat/completions", `{"model":"auto-free","messages":[{"role":"user","content":"`+strings.Repeat("x", 9000)+`"}]}`)
	want(t, "status", resp.StatusCode, 400)
	want(t, "code", strings.Contains(body, "context_length_exceeded"), true)
}

func TestFailoverAndCooldown(t *testing.T) {
	for _, status := range []int{500, 502, 503, 504} {
		f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
			if m == "a" {
				fail(w, status, "boom", "")
				return
			}
			ok(w)
		})
		resp, _ := f.chat("auto-free")
		want(t, "status", resp.StatusCode, 200)
		want(t, "model", resp.Header.Get("X-Router-Model"), "b")
		want(t, "sent", f.sent(), "a:free,b:free")
		f.chat("auto-free")
		want(t, "failed model is skipped", f.sent(), "b:free")
		rec := f.records()[1]
		want(t, "both attempts logged", fmt.Sprint(len(rec.Attempts), rec.Attempts[0].Result, rec.Attempts[1].Result), "2boomok")
		want(t, "cooldown", f.rt.health.Snapshot("a").Failures, 1)
	}
}

func TestExactModelReturnsItsError(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { fail(w, 500, "exploded", "") })
	resp, body := f.chat("a")
	want(t, "status", resp.StatusCode, 500)
	want(t, "provider body", strings.Contains(body, "exploded"), true)
	want(t, "no failover", f.sent(), "a:free")
}

func TestAllModelsFail(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) { fail(w, 500, "bad_"+m, "") })
	resp, body := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 503)
	for _, s := range []string{"all_models_failed", "a: bad_a", "b: bad_b", "c: bad_c"} {
		want(t, s, strings.Contains(body, s), true)
	}
	want(t, "each once", f.sent(), "a:free,b:free,c:free")
	f.chat("auto-free")
	want(t, "all cooling: still tried, soonest first", f.sent(), "a:free,b:free,c:free")
}

func TestBadRequestIsNotAModelFailure(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { fail(w, 400, "bad_param", "") })
	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 400)
	want(t, "not retried", f.sent(), "a:free")
	want(t, "no cooldown", f.rt.health.Snapshot("a").Failures, 0)
}

func TestRateLimitWaits(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, n int) {
		if n == 1 {
			fail(w, 429, "free_tier_rate_limit", "1")
			return
		}
		ok(w)
	})
	f.rt.limiter, f.rt.cfg.SharedLimit = NewLimiter(time.Minute, 5), true
	f.rt.Refresh(context.Background())
	start := time.Now()
	resp, body := f.chat("auto-free")
	want(t, body, resp.StatusCode, 200)
	want(t, "waited", time.Since(start) >= time.Second, true)
	want(t, "not counted as failure", f.rt.health.Snapshot("a").Failures, 0)
}

func TestAccountErrorStops(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { fail(w, 401, "invalid", "") })
	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 502)
	want(t, "one call", f.sent(), "a:free")
}

func TestSpendGuard(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { io.WriteString(w, `{}`) })
	for range 2 {
		resp, body := f.chat("auto-free")
		want(t, "status", resp.StatusCode, 503)
		want(t, "guard", strings.Contains(body, "spend_guard"), true)
	}
	want(t, "one call", f.sent(), "a:free")
	st, _ := f.rt.store.View()
	want(t, "saved across restarts", st.SpendStop[uncensoredLabs] != "", true)
}

func TestTimeoutFailsOver(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, r *http.Request, m string, _ int) {
		if m == "a" {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			return
		}
		ok(w)
	}, func(c *Config) { c.NonStreamLimit = 200 * time.Millisecond })
	resp, body := f.chat("auto-free")
	want(t, body, resp.StatusCode, 200)
	want(t, "recorded", f.rt.health.Snapshot("a").LastError, "timeout")
}

func TestCutOffReplyFailsOver(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		w.Header().Set("X-UL-Tier", "free")
		if m == "a" {
			io.WriteString(w, `{"half":`)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		ok(w)
	})
	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 200)
	want(t, "model", resp.Header.Get("X-Router-Model"), "b")
}

func sse(w http.ResponseWriter, lines ...string) {
	w.Header().Set("X-UL-Tier", "free")
	w.Header().Set("Content-Type", "text/event-stream")
	for _, l := range lines {
		io.WriteString(w, l+"\n\n")
		w.(http.Flusher).Flush()
	}
}

func TestStreamErrorBeforeDataFailsOver(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == "a" {
			sse(w, ": keep-alive", `data: {"error":{"code":"stream_incomplete"}}`)
			return
		}
		sse(w, ": keep-alive", `data: {"choices":[]}`, `data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":9}}`, "data: [DONE]")
	})
	resp, body := f.chat("auto-free", `,"stream":true`)
	want(t, "status", resp.StatusCode, 200)
	want(t, "complete", strings.HasSuffix(body, "data: [DONE]\n\n"), true)
	want(t, "usage requested", fmt.Sprint(f.last["stream_options"]), "map[include_usage:true]")
	rec := f.records()[0]
	want(t, "tokens", fmt.Sprint(rec.TokensIn, rec.TokensOut, rec.Model), "5 9b")
}

func TestStreamIsLiveAndBreakIsVisible(t *testing.T) {
	gate := make(chan struct{})
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
		sse(w, "data: 1")
		<-gate
		panic(http.ErrAbortHandler)
	})
	req, _ := http.NewRequest("POST", f.url+"/v1/chat/completions", strings.NewReader(`{"model":"auto-free","stream":true}`))
	req.Header.Set("Authorization", "Bearer "+f.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 9)
	io.ReadFull(resp.Body, buf) // arrives while the provider is still open
	want(t, "first event", string(buf), "data: 1\n\n")
	close(gate)
	_, err = io.ReadAll(resp.Body)
	want(t, "break is visible", err != nil, true)
	time.Sleep(50 * time.Millisecond)
	want(t, "counted against the model", f.rt.health.Snapshot("a").LastError, "stream_cut_off")
}

func TestConversationStaysOnItsModel(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, n int) {
		if m == "a" && n == 1 {
			fail(w, 500, "x", "")
			return
		}
		ok(w)
	})
	body := `{"model":"auto-free","messages":[{"role":"user","content":"start"}]}`
	f.do("POST", "/v1/chat/completions", body)
	f.rt.health.Reset("a") // a has recovered
	f.sent()
	f.do("POST", "/v1/chat/completions", strings.Replace(body, `}]}`, `},{"role":"assistant","content":"hi"},{"role":"user","content":"more"}]}`, 1))
	want(t, "same conversation", f.sent(), "b:free")
	f.chat("auto-free")
	want(t, "new conversation", f.sent(), "a:free")
}

func TestRepeatingAgentIsPaused(t *testing.T) {
	f := setup(t, always)
	body := `{"model":"auto-free","messages":[{"role":"user","content":"again"}]}`
	for i := range repeatLimit {
		resp, _ := f.do("POST", "/v1/chat/completions", body)
		want(t, fmt.Sprint("request ", i), resp.StatusCode, 200)
	}
	resp, out := f.do("POST", "/v1/chat/completions", body)
	want(t, "paused", resp.StatusCode, 403)
	want(t, "code", strings.Contains(out, "agent_paused"), true)
}

func TestHourlyLimitPauses(t *testing.T) {
	f := setup(t, always, func(c *Config) { c.HourlyLimit = 2 })
	f.chat("auto-free")
	f.chat("auto-free")
	resp, _ := f.chat("auto-free")
	want(t, "paused", resp.StatusCode, 403)
	st, _ := f.rt.store.View()
	want(t, "saved", st.Agents["one"].Paused != "", true)
}

// --- queue, health, storage ---

func acquire(l *Limiter, agent string, timeout time.Duration, models ...string) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, release, err := l.Acquire(ctx, agent, models, false)
	return release, err
}

func TestSharedBudgetAndWindow(t *testing.T) {
	l := NewLimiter(300*time.Millisecond, 50)
	l.SetAccount("p", 10, 2)
	l.SetLimits("a", "p", 10, 2)
	l.SetLimits("b", "p", 10, 2)
	start := time.Now()
	for i := range 11 {
		release, err := acquire(l, "x", time.Second, []string{"a", "b"}[i%2])
		if err != nil {
			t.Fatal(err)
		}
		release()
		if i == 9 {
			want(t, "ten at once", time.Since(start) < 200*time.Millisecond, true)
		}
	}
	want(t, "eleventh waits", time.Since(start) >= 300*time.Millisecond, true)
}

func TestAgentsTakeTurns(t *testing.T) {
	l := NewLimiter(time.Minute, 20)
	l.SetLimits("a", "p", 100, 1)
	hold, _ := acquire(l, "first", time.Second, "a")
	order := make(chan string, 8)
	var wg sync.WaitGroup
	for i, agent := range []string{"busy", "busy", "busy", "quiet"} {
		wg.Go(func() {
			release, err := acquire(l, agent, 2*time.Second, "a")
			if err == nil {
				order <- agent
				release()
			}
		})
		for q := 0; q <= i; q, _, _ = l.Status() {
			time.Sleep(time.Millisecond)
		}
	}
	hold()
	wg.Wait()
	want(t, "turns", fmt.Sprint(<-order, <-order, <-order, <-order), "busyquietbusybusy")
}

func TestQueueFullTimeoutAndCleanup(t *testing.T) {
	l := NewLimiter(time.Minute, 1)
	l.SetAccount("p", 10, 2)
	l.SetLimits("a", "p", 10, 1)
	hold, _ := acquire(l, "x", time.Second, "a")
	done := make(chan error)
	go func() {
		release, err := acquire(l, "x", 2*time.Second, "a")
		if err == nil {
			release()
		}
		done <- err
	}()
	for q := 0; q == 0; q, _, _ = l.Status() {
		time.Sleep(time.Millisecond)
	}
	_, err := acquire(l, "y", time.Second, "a")
	want(t, "full", err, errQueueFull)
	hold()
	want(t, "queued request runs", <-done, nil)
	hold, _ = acquire(l, "x", time.Second, "a")
	_, err = acquire(l, "y", 20*time.Millisecond, "a")
	want(t, "timeout", err, errQueueTimeout)
	hold()
	q, m, _ := l.Status()
	want(t, "clean", fmt.Sprint(q, m["a"].InFlight, len(l.ring), len(l.queues)), "0 0 0 0")
}

func TestCooldownGrowsAndOneTestRequest(t *testing.T) {
	h := LoadHealth(t.TempDir())
	for i, step := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		h.Failure("a", "x", 0)
		got := time.Until(h.Snapshot("a").Until).Round(time.Second)
		want(t, fmt.Sprint("step ", i), got, step)
		h.models["a"].Until = time.Now().Add(-time.Millisecond)
	}
	h.Start("a")
	ready, _ := h.Order([]string{"a", "b"}, "")
	want(t, "tested by one request only", ready, []string{"b", "a"})
	h.Success("a")
	ready, _ = h.Order([]string{"a", "b"}, "")
	want(t, "back in place", ready, []string{"a", "b"})
}

func TestLogKeepsNewestWithinLimit(t *testing.T) {
	l := NewLog(t.TempDir(), "x", 40<<10, 120<<10, time.Hour)
	pad := strings.Repeat("p", 1000)
	for i := range 500 {
		l.Write(map[string]any{"i": i, "pad": pad})
	}
	var got []int
	var size int64
	for _, f := range l.files() {
		fi, _ := os.Stat(f)
		size += fi.Size()
	}
	l.Read(func(line []byte) bool {
		var v struct{ I int }
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatalf("broken line: %v", err)
		}
		got = append(got, v.I)
		return true
	})
	want(t, "within limit", size <= 120<<10, true)
	want(t, "newest first", got[0], 499)
	for i := range got {
		if got[i] != 499-i {
			t.Fatalf("gap at %d: %d", i, got[i])
		}
	}
}

// A provider may count more tokens than our estimate and refuse. A model with
// more room gets the request; one with no more room is not asked.
func TestTooLongMovesToABiggerModel(t *testing.T) {
	refuse := map[string]bool{"b": true}
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if refuse[m] {
			fail(w, 400, "context_length_exceeded", "")
			return
		}
		ok(w)
	})
	f.rt.store.Update(func(st *State) error { st.Order = []string{"b", "c", "a"}; return nil })

	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 200)
	want(t, "c is no roomier than b", f.sent(), "b:free,a:free")
	want(t, "not a model failure", f.rt.health.Snapshot("b").Failures, 0)

	resp, body := f.chat("b")
	want(t, "an exact model is not swapped", resp.StatusCode, 400)
	want(t, "sent once", f.sent(), "b:free")

	refuse = map[string]bool{"a": true, "b": true, "c": true}
	resp, body = f.chat("auto-free")
	want(t, "status when nothing fits", resp.StatusCode, 400)
	want(t, "the caller is told why "+body, strings.Contains(body, `"code":"context_length_exceeded"`), true)
}

func TestTokensAreLogged(t *testing.T) {
	for _, c := range []struct {
		usage           string
		in, out, cached int
	}{
		{`{"prompt_tokens":100,"completion_tokens":5}`, 100, 5, 0},
		{`{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":80}}`, 100, 5, 80},
		{`{"input_tokens":100,"output_tokens":5,"input_tokens_details":{"cached_tokens":60}}`, 100, 5, 60},
		{`{"prompt_tokens":100,"completion_tokens":5,"prompt_cache_hit_tokens":40}`, 100, 5, 40},
	} {
		var got tokens
		parseUsage([]byte(`{"usage":`+c.usage+`}`), &got)
		want(t, c.usage, got, tokens{c.in, c.out, c.cached})
	}

	usage := `"usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":80}}`
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, n int) {
		w.Header().Set("X-UL-Tier", "free")
		if n == 1 {
			io.WriteString(w, `{"choices":[],`+usage+`}`)
			return
		}
		io.WriteString(w, "data: {\"choices\":[],"+usage+"}\n\ndata: [DONE]\n\n")
	})
	f.chat("a")
	f.chat("a", `,"stream":true`)
	log := f.records()
	want(t, "requests", len(log), 2)
	for _, r := range log {
		want(t, "logged", []int{r.TokensIn, r.TokensOut, r.TokensCached}, []int{100, 5, 80})
	}
}

// Audio is refused by name, not as a conversation that is too long.
func TestAudioIsRefused(t *testing.T) {
	f := setup(t, always)
	clip := strings.Repeat("A", 1<<20)
	for name, c := range map[string]struct{ path, body string }{
		"chat":      {chatPath, `{"model":"auto-free","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"format":"wav","data":"` + clip + `"}}]}]}`},
		"by link":   {chatPath, `{"model":"a","messages":[{"role":"user","content":[{"type":"audio_url","audio_url":{"url":"x"}}]}]}`},
		"responses": {"/responses", `{"model":"auto-free","input":[{"type":"input_audio","input_audio":{"data":"x"}}]}`},
	} {
		resp, body := f.do("POST", "/v1"+c.path, c.body)
		want(t, name+" status", resp.StatusCode, 400)
		want(t, name+" code", strings.Contains(body, `"code":"audio_not_supported"`), true)
	}
	want(t, "nothing sent", f.sent(), "")
	want(t, "logged", f.records()[0].Outcome, "audio_not_supported")

	// Naming the type in text or in a tool is not sending audio.
	resp, _ := f.do("POST", "/v1"+chatPath, `{"model":"auto-free","messages":[{"role":"user","content":"what is \"input_audio\"?"}],`+
		`"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"input_audio":{"type":"string"}}}}}]}`)
	want(t, "words about audio", resp.StatusCode, 200)
}

// A small model saying "too long" while a bigger one is only failing for now
// must not make the caller cut its conversation down.
func TestBusyBiggerModelIsNotTooLong(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == "a" { // the model with the most room
			fail(w, 503, "free_tier_busy", "")
			return
		}
		fail(w, 400, "context_length_exceeded", "")
	})
	f.rt.store.Update(func(st *State) error { st.Order = []string{"a", "b", "c"}; return nil })

	resp, body := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 503)
	want(t, "both were asked", f.sent(), "a:free,b:free")
	want(t, "code", strings.Contains(body, `"code":"larger_model_busy"`), true)
	want(t, "nothing to shorten for", strings.Contains(body, "context"), false)
	want(t, "says when to retry", resp.Header.Get("Retry-After") != "", true)
	want(t, "logged", f.records()[0].Outcome, "larger_model_busy")

	resp, body = f.chat("b")
	want(t, "an exact model keeps its own answer", resp.StatusCode, 400)
	want(t, "exact code", strings.Contains(body, `"code":"context_length_exceeded"`), true)
}

// Providers count differently: after one says "too long", another's model of the
// same size is still asked, but its smaller ones and the first one's others are not.
func TestTooLongStillAsksAnotherProviderOfTheSameSize(t *testing.T) {
	refuse := map[string]bool{"b": true}
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if refuse[m] {
			fail(w, 400, "context_length_exceeded", "")
			return
		}
		ok(w)
	})
	addProviderKey(f, infron, "ik1", infronKey)
	f.mu.Lock()
	f.infronList = infronEntry("x/less-uncensored:free", 500, 100) + "," + infronEntry("x/same-uncensored:free", 1000, 100)
	f.mu.Unlock()
	if err := f.rt.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.rt.store.Update(func(st *State) error {
		st.Order = []string{"b", "c", "infron/x/less-uncensored", "infron/x/same-uncensored", "a"}
		return nil
	})

	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 200)
	want(t, "the other provider's same size", f.sent(), "b:free,x/same-uncensored:free")

	refuse = map[string]bool{"b": true, "x/same-uncensored": true}
	resp, _ = f.chat("auto-free")
	want(t, "status with a bigger one left", resp.StatusCode, 200)
	want(t, "then the bigger one", f.sent(), "b:free,x/same-uncensored:free,a:free")

	refuse["a"] = true
	resp, body := f.chat("auto-free")
	want(t, "status when nothing fits", resp.StatusCode, 400)
	want(t, "the caller is told why "+body, strings.Contains(body, `"code":"context_length_exceeded"`), true)
	want(t, "each asked once", f.sent(), "b:free,x/same-uncensored:free,a:free")
}

// An agent that gives up on a request says nothing about the model or the key:
// neither is rested, and it is not counted as an error.
func TestClientLeavingCostsNothing(t *testing.T) {
	arrived := make(chan struct{}, 2)
	f := setup(t, func(w http.ResponseWriter, r *http.Request, _ string, n int) {
		if n > 2 {
			ok(w)
			return
		}
		if n == 2 { // leaves part way through the reply
			w.Header().Set("X-UL-Tier", "free")
			io.WriteString(w, "data: {\"choices\":[]}\n\n")
			http.NewResponseController(w).Flush()
		}
		arrived <- struct{}{}
		<-r.Context().Done()
	})

	for i, stream := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "POST", f.url+"/v1/chat/completions",
			strings.NewReader(fmt.Sprintf(`{"model":"auto-free","stream":%t,"messages":[{"role":"user","content":"leave %d"}]}`, stream, i)))
		req.Header.Set("Authorization", "Bearer "+f.key)
		started, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			resp.Body.Read(make([]byte, 1))
			close(started)
			io.Copy(io.Discard, resp.Body)
		}()
		<-arrived
		if stream {
			<-started
		}
		cancel()
		<-done
		for limit := time.Now().Add(5 * time.Second); len(f.records()) <= i; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatal("the request was not logged")
			}
		}
		rec := f.records()[i]
		want(t, "outcome", rec.Outcome, "client_left")
		want(t, "not an error", rec.failed(), false)
		want(t, "no failure", f.rt.health.Snapshot("a").Failures, 0)
		want(t, "no rest", f.rt.health.Snapshot("a").Until.IsZero(), true)
	}
	for _, row := range f.rt.usage.Rows(1) {
		want(t, "errors in the totals", row.Errors, 0)
	}

	f.sent()
	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 200)
	want(t, "the same model and key are used next", f.sent(), "a:free")
}
