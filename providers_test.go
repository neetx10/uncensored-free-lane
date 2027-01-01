package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func addProviderKey(f *fixture, provider, id, secret string) {
	f.t.Helper()
	err := f.rt.store.Update(func(st *State) error {
		st.ProviderKeys = append(st.ProviderKeys, ProviderKey{
			ID: id, Provider: provider, Label: id, Last4: secret[len(secret)-4:],
			Cipher: f.rt.vault.Seal(id, secret), Added: time.Now(),
		})
		if st.Active[provider] == "" {
			st.Active[provider] = id
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.rt.Refresh(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func TestNoCardProvidersCatalogAndUpstreamIDs(t *testing.T) {
	f := setup(t, always)
	// Without keys, none of the new providers' models appear.
	_, body := f.do("GET", "/v1/models", "")
	for _, hidden := range []string{ktAbliterated, ktUncensored, ktQwen38, mnSapphira, mnNevoria, ehHermes} {
		want(t, "hidden without key: "+hidden, strings.Contains(body, hidden), false)
	}

	both(f)
	addProviderKey(f, kitani, "kk1", kitaniKey)
	addProviderKey(f, meganova, "mk1", meganovaKey)
	addProviderKey(f, electronhub, "ek1", electronhubKey)

	_, body = f.do("GET", "/v1/models", "")
	// Uncensored / abliterated / RP models are exposed; aligned/generic ones are not.
	for _, shown := range []string{
		iwModel, ktAbliterated, ktUncensored, ktQwen38,
		mnSapphira, mnNevoria, "FallenMerick/MN-Violet-Lotus-12B",
		"Sao10K/L3-70B-Euryale-v2.1", "Sao10K/L3-8B-Stheno-v3.2",
		"hermes-4-70b:free",
	} {
		want(t, "shown with key: "+shown, strings.Contains(body, `"`+shown+`"`), true)
	}
	for _, excluded := range []string{`"qwen/qwen4-35b-a3b"`, "meganova-ai/manta-mini-1.0", "gpt-6-luna:free"} {
		want(t, "excluded standard model: "+excluded, strings.Contains(body, excluded), false)
	}

	// Kitani and Inferway share the same upstream model ID without colliding.
	resp, _ := f.chat(ktUncensored)
	want(t, "kitani status", resp.StatusCode, 200)
	want(t, "kitani upstream model ID", f.sent(), "qwen/qwen4-35b-a3b-uncensored")
	want(t, "kitani used its own quota", f.rt.quota.UsedReqs(f.rt.catalog.Get(kitani), ktUncensored, ""), 1)
	want(t, "inferway quota untouched", f.rt.quota.Used(inferway), 0)

	resp, _ = f.chat(iwModel)
	want(t, "inferway status", resp.StatusCode, 200)
	want(t, "inferway upstream model ID", f.sent(), "qwen/qwen4-35b-a3b-uncensored")
	want(t, "inferway token quota counted", f.rt.quota.Used(inferway), 7+3*inferwayOutputCost)

	// ElectronHub accepts both public :free ID and bare ID, and sends :free upstream.
	resp, _ = f.chat("hermes-4-70b:free")
	want(t, "electronhub status", resp.StatusCode, 200)
	want(t, "electronhub upstream model ID", f.sent(), "hermes-4-70b:free")
	want(t, "electronhub req quota counted", f.rt.quota.UsedReqs(f.rt.catalog.Get(electronhub), ehHermes, ""), 1)
}

func TestDailyRequestQuotaAndRefunds(t *testing.T) {
	calls := 0
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == "qwen/qwen4-35b-a3b-abliterated" {
			calls++
			if calls == 1 {
				fail(w, 500, "boom", "")
				return
			}
		}
		ok(w)
	}, func(c *Config) { c.KitaniDailyReqs = 2 })
	addProviderKey(f, kitani, "kk1", kitaniKey)

	// Failing call is refunded and does not consume one of the 2 daily requests.
	resp, _ := f.chat(ktAbliterated)
	want(t, "failed call", resp.StatusCode, 500)
	p := f.rt.catalog.Get(kitani)
	want(t, "refunded on 500", f.rt.quota.UsedReqs(p, ktAbliterated, ""), 0)

	// Two successful calls exhaust the shared account request quota across all Kitani models.
	resp, _ = f.chat(ktAbliterated)
	want(t, "first ok", resp.StatusCode, 200)
	resp, _ = f.chat(ktUncensored)
	want(t, "second ok", resp.StatusCode, 200)
	want(t, "saved across restarts", func() int {
		f.rt.quota.Flush()
		return LoadQuota(f.dir).UsedReqs(p, ktAbliterated, "")
	}(), 2)

	f.sent()
	resp, body := f.chat(ktQwen38)
	want(t, "third blocked", resp.StatusCode, 429)
	want(t, "daily_allowance_used", strings.Contains(body, "daily_allowance_used"), true)
	want(t, "nothing sent upstream", f.sent(), "")
}

func TestKitaniFreeTierLimitRetryAfterDistinction(t *testing.T) {
	waitHeader := "60"
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
		fail(w, 429, "free_tier_limit", waitHeader)
	}, func(c *Config) {
		// Short budget (< minAttempt) returns after the first 429 instead of
		// sleeping through the 60 s Retry-After header.
		c.Budget = 2 * time.Second
	})
	addProviderKey(f, kitani, "kk1", kitaniKey)
	p := f.rt.catalog.Get(kitani)

	// Short Retry-After (e.g. 20 RPM) must NOT burn the daily quota.
	f.chat(ktAbliterated)
	want(t, "short 429 does not exhaust daily", f.rt.quota.UsedReqs(p, ktAbliterated, ""), 0)

	// Long Retry-After (> 1h) indicates the daily limit and exhausts today's counter.
	waitHeader = "14400"
	f.rt.limiter.Wake("")
	f.chat(ktUncensored)
	want(t, "long 429 exhausts daily", f.rt.quota.UsedReqs(p, ktUncensored, ""), kitaniDailyReqs)
}

func TestMegaNovaPerModelDailyQuota(t *testing.T) {
	f := setup(t, always, func(c *Config) { c.MegaNovaDailyReqs = 1 })
	addProviderKey(f, meganova, "mk1", meganovaKey)
	p := f.rt.catalog.Get(meganova)

	resp, _ := f.chat(mnSapphira)
	want(t, "sapphira first ok", resp.StatusCode, 200)
	resp, body := f.chat(mnSapphira)
	want(t, "sapphira second blocked", resp.StatusCode, 429)
	want(t, "sapphira code", strings.Contains(body, "daily_allowance_used"), true)

	// Another MegaNova model still has its own daily allowance.
	resp, _ = f.chat(mnNevoria)
	want(t, "nevoria still ok", resp.StatusCode, 200)
	want(t, "sapphira count", f.rt.quota.UsedReqs(p, mnSapphira, ""), 1)
	want(t, "nevoria count", f.rt.quota.UsedReqs(p, mnNevoria, ""), 1)
}

func TestResetHourBoundary(t *testing.T) {
	now := time.Now().UTC()
	d0 := dayFor(0)
	want(t, "midnight day", d0, now.Format(time.DateOnly))
	d21 := dayFor(21)
	if now.Hour() >= 21 {
		want(t, "after 21:00 UTC uses today", d21, now.Format(time.DateOnly))
	} else {
		want(t, "before 21:00 UTC uses previous UTC day", d21, now.Add(-24*time.Hour).Format(time.DateOnly))
	}
	r := nextReset(21)
	want(t, "nextReset hour is 21 UTC", r.Hour(), 21)
	want(t, "nextReset is in the future", r.After(now), true)
	want(t, "nextReset within 24h", r.Sub(now) <= 24*time.Hour, true)
}

func TestNewProvidersRequireFreeOnlyConfirmationAndProvidersEndpoint(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	for _, c := range []struct{ id, key string }{
		{infron, "if_test_key_0123456789"},
		{kitani, "kt_test_key_0123456789"},
		{meganova, "mn_test_key_0123456789"},
		{electronhub, "eh_test_key_0123456789"},
	} {
		status, _ := admin.call("POST", "/keys", `{"provider":"`+c.id+`","label":"k1","key":"`+c.key+`"}`)
		want(t, c.id+" unconfirmed rejected", status, 400)
		status, body := admin.call("POST", "/keys", `{"provider":"`+c.id+`","label":"k1","key":"`+c.key+`","free_only":true}`)
		want(t, c.id+" confirmed "+body, status, 200)
	}
	status, _ := admin.call("POST", "/keys", `{"provider":"infron","label":"bad","key":"if_rejected_0123456789","free_only":true}`)
	want(t, "infron rejected key", status, 400)

	status, body := admin.call("GET", "/providers", "")
	want(t, "GET /providers status", status, 200)
	var list []struct {
		ID               string `json:"id"`
		Handle           string `json:"handle"`
		SignupURL        string `json:"signup_url"`
		KeyCount         int    `json:"key_count"`
		NeedsFreeConfirm bool   `json:"needs_free_confirm"`
		DailyReqs        int    `json:"daily_reqs"`
		PerModelDaily    bool   `json:"per_model_daily"`
		ResetHourUTC     int    `json:"reset_hour_utc"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	want(t, "6 providers returned", len(list), 6)
	byID := map[string]int{}
	for i, p := range list {
		byID[p.ID] = i
		want(t, p.ID+" has https signup_url", strings.HasPrefix(p.SignupURL, "https://"), true)
	}
	want(t, "uncensoredlabs handle", list[byID[uncensoredLabs]].Handle, "#uncensoredlabs")
	want(t, "uncensoredlabs signup", list[byID[uncensoredLabs]].SignupURL, "https://uncensoredlabs.dev/signup")
	want(t, "inferway signup", list[byID[inferway]].SignupURL, "https://inferway.ai/sign-up")
	want(t, "infron handle", list[byID[infron]].Handle, "#infron")
	want(t, "infron signup", list[byID[infron]].SignupURL, "https://infron.ai/sign-up")
	want(t, "infron daily reqs", list[byID[infron]].DailyReqs, infronDailyReqs)
	want(t, "kitani signup", list[byID[kitani]].SignupURL, "https://kitani.ai/signup")
	want(t, "meganova signup", list[byID[meganova]].SignupURL, "https://console.meganova.ai/register")
	want(t, "electronhub signup", list[byID[electronhub]].SignupURL, "https://app.electronhub.ai")
	want(t, "uncensoredlabs no confirm", list[byID[uncensoredLabs]].NeedsFreeConfirm, false)
	want(t, "kitani key count", list[byID[kitani]].KeyCount, 1)
	want(t, "kitani daily reqs", list[byID[kitani]].DailyReqs, kitaniDailyReqs)
	want(t, "meganova per model daily", list[byID[meganova]].PerModelDaily, true)
	want(t, "electronhub reset hour", list[byID[electronhub]].ResetHourUTC, 21)
}

func TestAutoFreeUsesEveryProvider(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == iwModel {
			fail(w, 500, "down", "")
			return
		}
		ok(w)
	})
	// Drop uncensoredlabs key so inferway (500K / 65K) is the primary provider.
	f.rt.store.Update(func(st *State) error {
		st.ProviderKeys = nil
		delete(st.Active, uncensoredLabs)
		return nil
	})
	both(f)

	autoInfo := func() (ctx, out int) {
		t.Helper()
		resp, body := f.do("GET", "/v1/models/auto-free", "")
		want(t, "GET /v1/models/auto-free", resp.StatusCode, 200)
		var m struct {
			Context int `json:"context_length"`
			Output  int `json:"max_output_tokens"`
		}
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return m.Context, m.Output
	}

	ctxLen, outLen := autoInfo()
	want(t, "inferway auto-free context", ctxLen, 500_000)
	want(t, "inferway auto-free output", outLen, 65_536)

	addProviderKey(f, infron, "ik1", infronKey)
	addProviderKey(f, kitani, "kk1", kitaniKey)
	addProviderKey(f, meganova, "mk1", meganovaKey)
	addProviderKey(f, electronhub, "ek1", electronhubKey)

	// Every keyed provider is in auto-free, but small ones do not shrink what it
	// advertises. Infron's limits count: its smallest model takes 262K.
	ctxLen, outLen = autoInfo()
	want(t, "auto-free context", ctxLen, 262_144)
	want(t, "auto-free output", outLen, 65_536)

	// With Inferway failing, auto-free moves on to the next in the admin's order.
	f.rt.store.Update(func(st *State) error {
		st.Order = []string{iwModel, ktAbliterated, ifGlm}
		return nil
	})
	resp, _ := f.chat("auto-free")
	want(t, "auto-free moved on to kitani", resp.StatusCode, 200)
	want(t, "in the saved order", f.sent(), iwModel+",qwen/qwen4-35b-a3b-abliterated")

	// Too long for Kitani's 32K: it is skipped, and Infron takes it.
	resp, _ = f.do("POST", "/v1/chat/completions", `{"model":"auto-free","messages":[{"role":"user","content":"`+strings.Repeat("x", 200_000)+`"}]}`)
	want(t, "long conversation", resp.StatusCode, 200)
	want(t, "skipped the small model", strings.HasSuffix(f.sent(), "z-ai/glm-5.3-flash-abliterated:free"), true)

	// With only small providers, their limits are what auto-free has.
	f.rt.store.Update(func(st *State) error {
		delete(st.Active, inferway)
		delete(st.Active, infron)
		delete(st.Active, meganova)
		delete(st.Active, electronhub)
		return nil
	})
	ctxLen, outLen = autoInfo()
	want(t, "kitani-only context", ctxLen, 32_768)
	want(t, "kitani-only output", outLen, 4_096)
}

func TestRefreshSkipsKeylessProviders(t *testing.T) {
	var unusedHits atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		unusedHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(down.Close)

	f := setup(t, always, func(c *Config) {
		c.InferwayURL = down.URL + "/inf/v1"
		c.InfronURL = down.URL + "/ifr/v1"
		c.KitaniURL = down.URL + "/kit/v1"
		c.MegaNovaURL = down.URL + "/mn/v1"
		c.ElectronHubURL = down.URL + "/eh/v1"
	})
	// Only uncensoredlabs has a key; unkeyed failing providers must be skipped and
	// must not make Refresh return an error (which would drop refresh interval to 30 s).
	if err := f.rt.Refresh(context.Background()); err != nil {
		t.Fatalf("expected nil error when only unkeyed providers are down, got %v", err)
	}
	want(t, "unused providers were not fetched", unusedHits.Load(), 0)

	// Adding a key to a failing provider causes its refresh to run and report the error.
	f.rt.store.Update(func(st *State) error {
		st.ProviderKeys = append(st.ProviderKeys, ProviderKey{
			ID: "kk1", Provider: kitani, Label: "kk1", Cipher: f.rt.vault.Seal("kk1", kitaniKey),
		})
		st.Active[kitani] = "kk1"
		return nil
	})
	if err := f.rt.Refresh(context.Background()); err == nil {
		t.Fatal("expected error when a keyed provider fails to refresh")
	}
	want(t, "keyed provider was fetched", unusedHits.Load(), 1)
}

func TestInfronFreeSuffixAndQuota(t *testing.T) {
	f := setup(t, always, func(c *Config) { c.InfronDailyReqs = 2 })
	_, body := f.do("GET", "/v1/models", "")
	for _, hidden := range []string{ifGlm, ifQwen} {
		want(t, "hidden without key: "+hidden, strings.Contains(body, hidden), false)
	}

	addProviderKey(f, infron, "ik1", infronKey)
	_, body = f.do("GET", "/v1/models", "")
	for _, shown := range []string{ifGlm + ":free", ifQwen + ":free"} {
		want(t, "shown with key: "+shown, strings.Contains(body, `"`+shown+`"`), true)
	}
	// Never expose un-suffixed paid variants.
	want(t, "un-suffixed paid variant hidden", strings.Contains(body, `"`+ifGlm+`"`), false)
	want(t, "cyber model offered", strings.Contains(body, `"infron/qwen/qwen4-35b-a3b-cyber:free"`), true)
	free, _ := f.rt.catalog.Free()
	for _, m := range free {
		if m.ID == "infron/qwen/qwen4-35b-a3b-cyber" {
			want(t, "labelled for what it is", m.Classification, "cyber")
		}
	}

	// Always sends exact :free ID upstream and counts against the shared team pool.
	resp, _ := f.chat(ifGlm + ":free")
	want(t, "glm ok", resp.StatusCode, 200)
	want(t, "sent with :free suffix", f.sent(), "z-ai/glm-5.3-flash-abliterated:free")
	resp, _ = f.chat(ifQwen)
	want(t, "qwen ok", resp.StatusCode, 200)
	want(t, "qwen sent with :free suffix", f.sent(), "qwen/qwen4-35b-a3b-uncensored:free")
	want(t, "shared quota used 2", f.rt.quota.UsedReqs(f.rt.catalog.Get(infron), ifGlm, ""), 2)

	resp, body = f.chat(ifGlm + ":free")
	want(t, "third blocked", resp.StatusCode, 429)
	want(t, "daily_allowance_used", strings.Contains(body, "daily_allowance_used"), true)
	want(t, "nothing sent upstream", f.sent(), "")
}

func TestInfronAllowListAndToolFiltering(t *testing.T) {
	f := setup(t, always)
	addProviderKey(f, infron, "ik1", infronKey)

	// Mixed paid extras + provider tool + client function tool + web_search tool_choice.
	extras := `,"web_search_options":{"search_context_size":"high"},"plugins":[{"id":"web"}],"fallback_models":["gpt-5"],"extra_paid":true,"temperature":0.4,"tools":[{"type":"web_search"},{"type":"function","function":{"name":"ping","parameters":{"type":"object"}}}],"tool_choice":{"type":"web_search"}`
	resp, _ := f.chat(ifGlm+":free", extras)
	want(t, "infron ok", resp.StatusCode, 200)
	f.mu.Lock()
	gotInfron := f.last
	f.mu.Unlock()
	for _, banned := range []string{"web_search_options", "plugins", "fallback_models", "extra_paid", "tool_choice"} {
		_, present := gotInfron[banned]
		want(t, "infron dropped "+banned, present, false)
	}
	want(t, "infron kept temperature", gotInfron["temperature"], 0.4)
	tools, _ := gotInfron["tools"].([]any)
	want(t, "infron kept only function tool", len(tools), 1)
	want(t, "kept tool is function", tools[0].(map[string]any)["type"], "function")

	// Only provider-side tool + tool_choice "auto" drops both.
	resp, _ = f.chat(ifGlm+":free", `,"tools":[{"type":"web_search_preview"}],"tool_choice":"auto"`)
	want(t, "infron web-only tool ok", resp.StatusCode, 200)
	f.mu.Lock()
	gotOnlyWeb := f.last
	f.mu.Unlock()
	_, hasTools := gotOnlyWeb["tools"]
	_, hasChoice := gotOnlyWeb["tool_choice"]
	want(t, "infron dropped web-only tools", hasTools, false)
	want(t, "infron dropped orphaned tool_choice", hasChoice, false)

	// A second "type" key, however spelled, cannot smuggle a paid tool through.
	for _, sneaky := range []string{
		`{"type":"function","type":"web_search"}`,
		`{"type":"web_search","type":"function"}`,
		`{"type":"function","Type":"web_search"}`,
		`{"type":"function","t\u0079pe":"web_search"}`,
	} {
		resp, _ = f.chat(ifGlm+":free", `,"tools":[`+sneaky+`],"tool_choice":`+sneaky)
		want(t, "sneaky tool ok", resp.StatusCode, 200)
		f.mu.Lock()
		got := f.last
		f.mu.Unlock()
		_, hasTools = got["tools"]
		_, hasChoice = got["tool_choice"]
		want(t, "sneaky tool dropped "+sneaky, hasTools, false)
		want(t, "sneaky tool_choice dropped "+sneaky, hasChoice, false)
	}

	// Other providers keep existing pass-through behavior unchanged.
	resp, _ = f.chat("a", extras)
	want(t, "uncensoredlabs ok", resp.StatusCode, 200)
	f.mu.Lock()
	gotUL := f.last
	f.mu.Unlock()
	for _, kept := range []string{"web_search_options", "plugins", "fallback_models", "extra_paid", "tool_choice"} {
		_, present := gotUL[kept]
		want(t, "uncensoredlabs kept "+kept, present, true)
	}
	ulTools, _ := gotUL["tools"].([]any)
	want(t, "uncensoredlabs kept both tools", len(ulTools), 2)
}

func TestInfronBalanceAndDailyMessages(t *testing.T) {
	for _, c := range []struct {
		name        string
		status      int
		msg         string
		exhausts    bool
		wantCode    string
		wantContain string
	}{
		{"402 balance error does not exhaust", 402, "Free model requires Team balance greater than $4.499999.", false, "upstream_account_error", "requires Team balance"},
		{"429 balance error does not exhaust", 429, "Free model requires Team balance greater than $4.499999.", false, "upstream_account_error", "requires Team balance"},
		{"generic 402 does not exhaust", 402, "Payment required for add-on.", false, "upstream_account_error", "Payment required for add-on."},
		{"429 daily limit message exhausts", 429, "Free model daily limit exceeded", true, "daily_allowance_used", "daily_allowance_used"},
		{"402 daily limit message exhausts", 402, "Free model daily limit exceeded", true, "daily_allowance_used", "daily_allowance_used"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": c.msg, "type": "infron_ai_error"}})
			}, func(cfg *Config) { cfg.Budget = 2 * time.Second })
			addProviderKey(f, infron, "ik1", infronKey)

			_, body := f.chat(ifGlm + ":free")
			want(t, "response contains "+c.wantContain+" got "+body, strings.Contains(body, c.wantContain), true)
			want(t, "outcome code", f.records()[0].Outcome, c.wantCode)
			p := f.rt.catalog.Get(infron)
			if c.exhausts {
				want(t, "daily quota exhausted", f.rt.quota.UsedReqs(p, ifGlm, ""), infronDailyReqs)
			} else {
				want(t, "daily quota untouched", f.rt.quota.UsedReqs(p, ifGlm, ""), 0)
				_, _, accounts := f.rt.limiter.Status()
				sec := accounts[infron].BlockedSeconds
				want(t, "paused briefly", sec > 0 && sec <= int(defaultPause.Seconds()), true)
			}
		})
	}
}

func TestInfronSharedTeamQuotaWithRotation(t *testing.T) {
	f := setup(t, always)
	addProviderKey(f, infron, "ik1", infronKey)
	f.rt.store.Update(func(st *State) error {
		st.ProviderKeys = append(st.ProviderKeys, ProviderKey{
			ID: "ik2", Provider: infron, Label: "ik2", Cipher: f.rt.vault.Seal("ik2", infronKey+"_ik2"),
		})
		st.Rotate[infron] = true
		return nil
	})
	// Two requests rotate across ik1 and ik2, sharing one 1,000/day counter.
	resp, _ := f.chat(ifGlm + ":free")
	want(t, "first ok", resp.StatusCode, 200)
	resp, _ = f.chat(ifGlm + ":free")
	want(t, "second ok", resp.StatusCode, 200)

	viewer := signIn(t, f, "vi", Viewer)
	status, body := viewer.call("GET", "/overview", "")
	want(t, "overview ok", status, 200)
	var ov struct {
		Providers []struct {
			ID        string `json:"id"`
			DailyReqs int    `json:"daily_reqs"`
			UsedReqs  int    `json:"used_reqs"`
		} `json:"providers"`
	}
	if err := json.Unmarshal([]byte(body), &ov); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range ov.Providers {
		if p.ID == infron {
			found = true
			want(t, "shared daily_reqs is 1000 not 2000", p.DailyReqs, infronDailyReqs)
			want(t, "shared used_reqs is 2", p.UsedReqs, 2)
		}
	}
	want(t, "infron in overview", found, true)
}

func TestInfronStopsOnAReportedCharge(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		stream      bool
		stops       bool
	}{
		{"free", `{"choices":[],"cost":0,"usage":{"prompt_tokens":1,"completion_tokens":1}}`, false, false},
		{"no cost given", `{"choices":[]}`, false, false},
		{"top level", `{"choices":[],"cost":0.000235,"cost_details":{}}`, false, true},
		{"in usage", `{"choices":[],"usage":{"cost":0.5}}`, false, true},
		{"streamed", `{"choices":[],"usage":{"prompt_tokens":1},"cost":0.01}`, true, true},
	} {
		f := setup(t, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
			if c.stream {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "data: {\"choices\":[{}]}\n\ndata: "+c.reply+"\n\ndata: [DONE]\n\n")
				return
			}
			io.WriteString(w, c.reply)
		})
		addProviderKey(f, infron, "ik1", infronKey)

		extra := ""
		if c.stream {
			extra = `,"stream":true`
		}
		resp, _ := f.chat(ifGlm, extra)
		want(t, c.name+": the paid-for reply still arrives", resp.StatusCode, 200)
		f.mu.Lock()
		usage, _ := f.last["usage"].(map[string]any)
		f.mu.Unlock()
		want(t, c.name+": asked for the cost", usage["include"], true)
		st, _ := f.rt.store.View()
		want(t, c.name+": stopped", st.SpendStop[infron] != "", c.stops)

		f.sent()
		f.chat(ifGlm, extra)
		want(t, c.name+": nothing more is sent", f.sent() == "", c.stops)
	}
}

func TestInfronBalanceWatch(t *testing.T) {
	f := setup(t, always)
	addProviderKey(f, infron, "ik1", infronKey)
	p := f.rt.catalog.Get(infron)
	check := func(balance string) (stop, watch, problem string) {
		f.mu.Lock()
		f.balance = balance
		f.mu.Unlock()
		f.rt.checkBalances(context.Background())
		st, _ := f.rt.store.View()
		watch, problem = f.rt.balanceStatus(st, p)
		return st.SpendStop[infron], watch, problem
	}

	stop, watch, _ := check(`{"credit_balance":5}`)
	want(t, "first reading", stop, "")
	want(t, "shown "+watch, strings.Contains(watch, "ik1: $5"), true)
	stop, _, _ = check(`{"credit_balance":7.5}`)
	want(t, "a top-up", stop, "")
	stop, _, problem := check(`{"data":{}}`)
	want(t, "an unreadable reply", stop, "")
	want(t, "is shown "+problem, strings.Contains(problem, "cannot be read"), true)
	stop, _, _ = check(`{"credit_balance":"7.499765"}`)
	want(t, "a fall "+stop, strings.Contains(stop, "fell from $7.5 to $7.499765"), true)
	f.chat(ifGlm)
	want(t, "nothing is sent after a fall", f.sent(), "")

	// Starting it again keeps it going until the balance falls once more.
	admin := signIn(t, f, "ad", Admin)
	status, body := admin.call("POST", "/spend-stop/clear", `{"provider":"infron"}`)
	want(t, "start again "+body, status, 200)
	stop, _, _ = check(`{"credit_balance":7.499765}`)
	want(t, "same balance after a restart", stop, "")
	// What was lost before that start is not waited for any more.
	stop, _, _ = check(`{"credit_balance":7.4}`)
	want(t, "another fall "+stop, strings.Contains(stop, restartsItself), true)
	stop, _, _ = check(`{"credit_balance":7.499765}`)
	want(t, "back where it was", stop, "")
}

// A stop for a fallen balance undoes itself only when the money is all back and
// nothing else stopped the provider.
func TestBalanceStopUndoesItself(t *testing.T) {
	var f *fixture
	var p *Provider
	balance := func(values ...string) (stop string) {
		t.Helper()
		for _, v := range values {
			f.mu.Lock()
			f.balance = `{"credit_balance":` + v + `}`
			f.mu.Unlock()
			f.rt.checkBalances(context.Background())
		}
		st, _ := f.rt.store.View()
		return st.SpendStop[infron]
	}
	start := func() {
		f = setup(t, always)
		addProviderKey(f, infron, "ik1", infronKey)
		p = f.rt.catalog.Get(infron)
		want(t, "running", balance("10"), "")
	}

	start()
	want(t, "stopped", balance("9.9") != "", true)
	f.chat(ifGlm)
	want(t, "nothing sent while stopped", f.sent(), "")
	want(t, "only partly back", balance("9.95") != "", true)
	want(t, "fallen again", balance("9.8") != "", true)
	want(t, "the first level is still the one", balance("9.9") != "", true)
	want(t, "all back", balance("10"), "")
	resp, _ := f.chat(ifGlm)
	want(t, "sent again", resp.StatusCode, 200)
	var log []string
	f.rt.audit.Read(func(line []byte) bool {
		var a Audit
		json.Unmarshal(line, &a)
		if a.User == "system" {
			log = append(log, a.Action)
		}
		return true
	})
	want(t, "every change is listed", slices.Contains(log, "balance changed from $9.9 to $10"), true)
	want(t, "and the restart", slices.Contains(log, "spend guard started forwarding again"), true)

	start()
	balance("9.9")
	stop := balance("60")
	want(t, "money added leaves it to the admin", stop != "" && !strings.Contains(stop, restartsItself), true)
	want(t, "even if it comes down to the old level", balance("10") != "", true)

	start()
	f.rt.spendStop(p, "a reply reported a charge.", "m")
	want(t, "a fall on top of a charge", balance("9.9", "10") != "", true)

	start()
	balance("9.9")
	f.rt.spendStop(p, "a reply reported a charge.", "m")
	want(t, "a charge on top of a fall", balance("10") != "", true)

	start()
	balance("9.9")
	admin := signIn(t, f, "ad", Admin)
	status, body := admin.call("DELETE", "/keys/ik1", "")
	want(t, "removed "+body, status, 200)
	st, _ := f.rt.store.View()
	want(t, "removing the key keeps the stop", st.SpendStop[infron] != "" && len(st.SpendResume) == 0, true)
}

func TestInfronModelsFollowItsList(t *testing.T) {
	f := setup(t, always)
	addProviderKey(f, infron, "ik1", infronKey)
	listed := func(entries ...string) string {
		t.Helper()
		f.mu.Lock()
		f.infronList = strings.Join(entries, ",")
		f.mu.Unlock()
		if err := f.rt.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		var ids []string
		free, _ := f.rt.catalog.Free()
		for _, m := range free {
			if m.Provider == infron {
				ids = append(ids, m.ID)
			}
		}
		return strings.Join(ids, ",")
	}
	good := func(id string) string { return infronEntry(id, 200_000, 65_536) }
	changed := func(id, old, new string) string { return strings.Replace(good(id), old, new, 1) }

	want(t, "the usual list", listed(good("z-ai/glm-5.3-flash-abliterated:free")), "infron/z-ai/glm-5.3-flash-abliterated")
	want(t, "a successor replaces it", listed(good("z-ai/glm-5.4-uncensored:free")), "infron/z-ai/glm-5.4-uncensored")
	resp, _ := f.chat("infron/z-ai/glm-5.4-uncensored:free")
	want(t, "new model works", resp.StatusCode, 200)
	want(t, "sent with :free", f.sent(), "z-ai/glm-5.4-uncensored:free")
	resp, _ = f.chat(ifGlm)
	want(t, "dropped model is refused", resp.StatusCode, 400)

	want(t, "nothing that may cost, keep data or refuse", listed(
		good("a/x-uncensored"),
		changed("a/price-uncensored:free", `"min_prompt_price":0`, `"min_prompt_price":0.1`),
		changed("a/endpoint-uncensored:free", `"completion_price":0,"cache`, `"completion_price":0.2,"cache`),
		changed("a/unpriced-uncensored:free", `"min_completion_price":0,`, ``),
		changed("a/cache-uncensored:free", `"cache_read_price":0`, `"cache_read_price":0.01`),
		changed("a/kept-uncensored:free", `"is_zdr":true`, `"is_zdr":false`),
		changed("a/collected-uncensored:free", `"deny"`, `"allow"`),
		changed("a/old-uncensored:free", `"deprecated":false`, `"deprecated":true`),
		changed("a/shown-uncensored:free", `"is_display_only":false`, `"is_display_only":true`),
		changed("a/nowhere-uncensored:free", `"providers":[`, `"providers":[],"x":[`),
		good("uncensored-lab/plain:free"),
		`42`, `{"id":"a/odd-uncensored:free","context_length":"big"}`,
		good("a/kept-one-abliterated:free"),
	), "infron/a/kept-one-abliterated")

	advertised := func() string {
		_, body := f.do("GET", "/v1/models/auto-free", "")
		return body
	}
	before := advertised()
	listed(infronEntry("a/tiny-uncensored:free", 8_192, 4_096))
	want(t, "a small newcomer does not shrink auto-free", advertised(), before)
}
