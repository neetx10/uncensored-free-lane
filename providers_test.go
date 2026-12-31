package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		{kitani, "kt_test_key_0123456789"},
		{meganova, "mn_test_key_0123456789"},
		{electronhub, "eh_test_key_0123456789"},
	} {
		status, _ := admin.call("POST", "/keys", `{"provider":"`+c.id+`","label":"k1","key":"`+c.key+`"}`)
		want(t, c.id+" unconfirmed rejected", status, 400)
		status, body := admin.call("POST", "/keys", `{"provider":"`+c.id+`","label":"k1","key":"`+c.key+`","free_only":true}`)
		want(t, c.id+" confirmed "+body, status, 200)
	}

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
	want(t, "5 providers returned", len(list), 5)
	byID := map[string]int{}
	for i, p := range list {
		byID[p.ID] = i
		want(t, p.ID+" has https signup_url", strings.HasPrefix(p.SignupURL, "https://"), true)
	}
	want(t, "uncensoredlabs handle", list[byID[uncensoredLabs]].Handle, "#uncensoredlabs")
	want(t, "uncensoredlabs signup", list[byID[uncensoredLabs]].SignupURL, "https://uncensoredlabs.dev/signup")
	want(t, "inferway signup", list[byID[inferway]].SignupURL, "https://inferway.ai/sign-up")
	want(t, "kitani signup", list[byID[kitani]].SignupURL, "https://kitani.ai/signup")
	want(t, "meganova signup", list[byID[meganova]].SignupURL, "https://console.meganova.ai/register")
	want(t, "electronhub signup", list[byID[electronhub]].SignupURL, "https://app.electronhub.ai")
	want(t, "uncensoredlabs no confirm", list[byID[uncensoredLabs]].NeedsFreeConfirm, false)
	want(t, "kitani key count", list[byID[kitani]].KeyCount, 1)
	want(t, "kitani daily reqs", list[byID[kitani]].DailyReqs, kitaniDailyReqs)
	want(t, "meganova per model daily", list[byID[meganova]].PerModelDaily, true)
	want(t, "electronhub reset hour", list[byID[electronhub]].ResetHourUTC, 21)
}

func TestSmallModelsDoNotShrinkAutoFree(t *testing.T) {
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

	addProviderKey(f, kitani, "kk1", kitaniKey)
	addProviderKey(f, meganova, "mk1", meganovaKey)
	addProviderKey(f, electronhub, "ek1", electronhubKey)

	// Small-context providers must not shrink auto-free's advertised limits.
	ctxLen, outLen = autoInfo()
	want(t, "auto-free context stays 500K", ctxLen, 500_000)
	want(t, "auto-free output stays 65K", outLen, 65_536)

	// auto-free does not fall back to manual-only small providers while inferway is keyed.
	resp, _ := f.chat("auto-free")
	want(t, "auto-free only tried inferway", f.sent(), iwModel)
	want(t, "auto-free fails instead of shrinking", resp.StatusCode, http.StatusServiceUnavailable)

	// All small-provider models remain directly usable by name.
	for _, id := range []string{ktAbliterated, mnSapphira, "hermes-4-70b:free"} {
		resp, _ := f.chat(id)
		want(t, "direct call ok: "+id, resp.StatusCode, 200)
	}

	// When only a small-context provider has a key, auto-free still serves it.
	f.rt.store.Update(func(st *State) error {
		delete(st.Active, inferway)
		delete(st.Active, meganova)
		delete(st.Active, electronhub)
		return nil
	})
	resp, _ = f.chat("auto-free")
	want(t, "kitani-only auto-free works", resp.StatusCode, 200)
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
