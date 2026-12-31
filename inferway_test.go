package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// both gives the fixture an Inferway key too.
func both(f *fixture) *fixture {
	err := f.rt.store.Update(func(st *State) error {
		st.ProviderKeys = append(st.ProviderKeys, ProviderKey{ID: "k2", Provider: inferway, Label: "iw", Cipher: f.rt.vault.Seal("k2", inferwayKey)})
		st.Active[inferway] = "k2"
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.rt.Refresh(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	return f
}

func TestInferwayNeedsAKey(t *testing.T) {
	f := setup(t, always)
	_, body := f.do("GET", "/v1/models", "")
	want(t, "hidden without key", strings.Contains(body, iwModel), false)
	both(f)
	_, body = f.do("GET", "/v1/models", "")
	want(t, "shown with key", strings.Contains(body, iwModel), true)
	want(t, "only its free model", strings.Contains(body, "other/paid"), false)
	resp, _ := f.chat(iwModel)
	want(t, "status", resp.StatusCode, 200)
	want(t, "sent without a suffix", f.sent(), iwModel)
	want(t, "allowance counted", f.rt.quota.Used(inferway), 7+3*inferwayOutputCost)
}

func TestOverflowsToInferwayWhenBusy(t *testing.T) {
	f := both(setup(t, always))
	f.rt.limiter, f.rt.cfg.SharedLimit = NewLimiter(time.Minute, 5), true
	f.rt.Refresh(context.Background())
	for range 10 { // the other provider's ten a minute
		f.chat("auto-free")
	}
	f.sent()
	resp, _ := f.chat("auto-free")
	want(t, "status", resp.StatusCode, 200)
	want(t, "used the other provider", f.sent(), iwModel)
}

func TestDailyAllowance(t *testing.T) {
	f := both(setup(t, always, func(c *Config) { c.InferwayDailyTokens = 100 }))
	f.rt.quota.add(inferway, 90)
	resp, body := f.chat(iwModel)
	want(t, "status", resp.StatusCode, 429)
	want(t, "code", strings.Contains(body, "daily_allowance_used"), true)
	want(t, "nothing sent", f.sent(), "")
	want(t, "saved across restarts", func() int { f.rt.quota.Flush(); return LoadQuota(f.dir).Used(inferway) }(), 90)
}

func TestProviderSaysAllowanceIsUsed(t *testing.T) {
	f := both(setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == iwModel {
			fail(w, 429, "free_quota_exhausted", "3600")
			return
		}
		fail(w, 500, "down", "")
	}))
	resp, _ := f.chat(iwModel)
	want(t, "status", resp.StatusCode, 429)
	want(t, "marked as used", f.rt.quota.Used(inferway), inferwayDailyTokens)
	want(t, "not a model failure", f.rt.health.Snapshot(iwModel).Failures, 0)
}

func TestOneAccountRejectedOthersStillServe(t *testing.T) {
	f := both(setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m != iwModel {
			fail(w, 401, "invalid_api_key", "")
			return
		}
		ok(w)
	}))
	resp, body := f.chat("auto-free")
	want(t, body, resp.StatusCode, 200)
	want(t, "one try on the rejected account", f.sent(), "a:free,"+iwModel)
}

func TestErrorWithStatus200(t *testing.T) {
	f := both(setup(t, func(w http.ResponseWriter, _ *http.Request, m string, _ int) {
		if m == iwModel {
			io.WriteString(w, "\n\n{\"error\":{\"code\":\"upstream_timeout\"}}")
			return
		}
		ok(w)
	}))
	f.rt.store.Update(func(st *State) error { st.Order = []string{iwModel}; return nil })
	resp, _ := f.chat("auto-free")
	want(t, "failed over", resp.Header.Get("X-Router-Model"), "a")
	want(t, "recorded", f.rt.health.Snapshot(iwModel).LastError, "upstream_timeout")
}

func TestInferwayKeyNeedsConfirmation(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	status, _ := admin.call("POST", "/keys", `{"provider":"inferway","label":"x","key":"iw_key_0123456789"}`)
	want(t, "unconfirmed", status, 400)
	status, body := admin.call("POST", "/keys", `{"provider":"inferway","label":"bad","key":"iw_rejected_0123456789","free_only":true}`)
	want(t, "wrong key "+body, status, 400)
	status, body = admin.call("POST", "/keys", `{"provider":"inferway","label":"x","key":"iw_key_0123456789","free_only":true}`)
	want(t, body, status, 200)
	st, _ := f.rt.store.View()
	want(t, "active for its provider", st.Active[inferway] != "" && st.Active[uncensoredLabs] == "k1", true)
	status, body = admin.call("GET", "/overview", "")
	want(t, "overview", status == 200 && strings.Contains(body, `"daily_tokens":1400000`), true)
}
