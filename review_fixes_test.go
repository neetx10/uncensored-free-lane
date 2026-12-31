package main

import (
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Finding 1: a skipped key must be tried immediately when preferred keys are full
// on RPM or concurrency (not just when resting past queueUntil).
func TestSkippedKeyUsedWhenPreferredKeyIsFull(t *testing.T) {
	var failProxy atomic.Bool
	failProxy.Store(true)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failProxy.Load() {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		req := r.Clone(r.Context())
		req.RequestURI = ""
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		maps.Copy(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	f := rotating(setup(t, always, func(c *Config) {
		c.QueueTimeout = 400 * time.Millisecond
		c.SharedLimit = true
	}), uncensoredLabs, "k3")
	admin := signIn(t, f, "ad", Admin)
	status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, proxy.URL))
	want(t, "set proxy "+body, status, 200)

	// Set account RPM = 2 so k1 still has 1 slot left after its single failed
	// attempt while k3 fills both slots (staying in Open(), not resting).
	f.rt.catalog.Get(uncensoredLabs).rpm = 2
	resp, _ := f.chat("a")
	want(t, "k3 covers failed k1 proxy", resp.StatusCode, 200)
	failProxy.Store(false)
	f.rt.limiter.Wake("")
	f.used()

	resp, _ = f.chat("a")
	want(t, "k3 takes its second RPM slot", resp.StatusCode, 200)
	want(t, "still skipped k1 for second request", f.used(), "k3")

	// Now k3 is full on RPM (2/2) while k1 is skipped (60 s) but ready (1/2).
	start := time.Now()
	resp, body = f.chat("a")
	want(t, "skipped key answers instead of queue_timeout: "+body, resp.StatusCode, 200)
	want(t, "immediately without waiting out queue", time.Since(start) < 250*time.Millisecond, true)
	want(t, "used skipped k1", f.used(), "main")
}

// Finding 3 (updated): CONNECT 502/503/504 and SOCKS5 unreachable/refused replies
// are ambiguous — treat them like proxy failures (skip proxy, try another key,
// do not cool the model), with reason wording "the proxy could not reach the provider".
func TestUpstreamUnreachableViaProxyIsNotProxyFailed(t *testing.T) {
	statusProxy := func(code int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	for _, c := range []struct {
		name      string
		code      int
		ambiguous bool
	}{
		{"CONNECT 502 Bad Gateway", http.StatusBadGateway, true},
		{"CONNECT 503 Service Unavailable", http.StatusServiceUnavailable, true},
		{"CONNECT 504 Gateway Timeout", http.StatusGatewayTimeout, true},
		{"CONNECT 407 Proxy Auth Required", http.StatusProxyAuthRequired, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, always)
			admin := signIn(t, f, "ad", Admin)
			status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, statusProxy(c.code)))
			want(t, "set proxy "+body, status, 200)
			f.rt.catalog.Get(uncensoredLabs).base = "https://provider.invalid/v1"

			resp, _ := f.chat("a")
			want(t, "status", resp.StatusCode, http.StatusBadGateway)
			att := f.records()[0].Attempts[0]
			want(t, "result", att.Result, "proxy_failed")
			want(t, "reason wording", strings.Contains(att.Reason, "the proxy could not reach the provider"), c.ambiguous)
			want(t, "model failures", f.rt.health.Snapshot("a").Failures, 0)
			st, _ := f.rt.store.View()
			want(t, "proxy skipped", f.rt.proxyRestLeft(keyProxy(st, uncensoredLabs, "")) > 0, true)
		})
	}

	socksReplyProxy := func(rep byte) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, 256)
					// Greeting
					if _, err := io.ReadFull(c, buf[:2]); err != nil {
						return
					}
					if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
						return
					}
					c.Write([]byte{0x05, 0x00}) // no auth
					// CONNECT request
					if _, err := io.ReadFull(c, buf[:4]); err != nil {
						return
					}
					switch buf[3] {
					case 0x01:
						io.ReadFull(c, buf[:6])
					case 0x03:
						io.ReadFull(c, buf[:1])
						io.ReadFull(c, buf[:int(buf[0])+2])
					case 0x04:
						io.ReadFull(c, buf[:18])
					}
					c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				}(conn)
			}
		}()
		return "socks5h://" + ln.Addr().String()
	}

	for _, c := range []struct {
		name      string
		rep       byte
		ambiguous bool
	}{
		{"SOCKS5 network unreachable", 0x03, true},
		{"SOCKS5 host unreachable", 0x04, true},
		{"SOCKS5 connection refused", 0x05, true},
		{"SOCKS5 TTL expired", 0x06, true},
		{"SOCKS5 ruleset denied", 0x02, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, always)
			admin := signIn(t, f, "ad", Admin)
			status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, socksReplyProxy(c.rep)))
			want(t, "set proxy "+body, status, 200)
			f.rt.catalog.Get(uncensoredLabs).base = "https://provider.invalid/v1"

			resp, _ := f.chat("a")
			want(t, "status", resp.StatusCode, http.StatusBadGateway)
			att := f.records()[0].Attempts[0]
			want(t, "result", att.Result, "proxy_failed")
			want(t, "reason wording", strings.Contains(att.Reason, "the proxy could not reach the provider"), c.ambiguous)
			want(t, "model failures", f.rt.health.Snapshot("a").Failures, 0)
			st, _ := f.rt.store.View()
			want(t, "proxy skipped", f.rt.proxyRestLeft(keyProxy(st, uncensoredLabs, "")) > 0, true)
		})
	}

	t.Run("rotation tries healthy key and skips SOCKS5 host unreachable proxy", func(t *testing.T) {
		f := rotating(setup(t, always), uncensoredLabs, "k3")
		admin := signIn(t, f, "ad", Admin)
		status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, socksReplyProxy(0x04)))
		want(t, "set socks5 proxy "+body, status, 200)

		// Request 1 hits k1 (host unreachable), logs ambiguous wording, skips k1, and k3 answers.
		resp, _ := f.chat("a")
		want(t, "first request answered by k3", resp.StatusCode, http.StatusOK)
		rec := f.records()[0]
		want(t, "two attempts on first request", len(rec.Attempts), 2)
		want(t, "k1 marked proxy_failed", rec.Attempts[0].Result, "proxy_failed")
		want(t, "ambiguous reason logged", strings.Contains(rec.Attempts[0].Reason, "the proxy could not reach the provider"), true)
		want(t, "model not cooled", f.rt.health.Snapshot("a").Failures, 0)

		// Requests 2-4 skip k1 and succeed directly on k3.
		for range 3 {
			resp, _ := f.chat("a")
			want(t, "followup answered by k3", resp.StatusCode, http.StatusOK)
			want(t, "skipped k1", len(f.records()[0].Attempts), 1)
		}
		want(t, "only k3 served", f.used(), "k3,k3,k3,k3")
	})
}

// Finding 4: when a reused proxied connection accepts the POST (forwarded to the
// provider) and then drops before replying, retrying must count both sends.
func TestReusedProxyRetryCountsSecondSend(t *testing.T) {
	var dropAfterForward atomic.Bool
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		shouldDrop := dropAfterForward.CompareAndSwap(true, false)
		body, _ := io.ReadAll(r.Body)
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), strings.NewReader(string(body)))
		req.Header = r.Header.Clone()
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body) // wait until upstream received and processed the POST
		if shouldDrop {
			mu.Lock()
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			mu.Unlock()
			return
		}
		// Forward a clean response.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, `{"ok":true,"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
	}))
	t.Cleanup(srv.Close)

	f := both(setup(t, always))
	addProviderKey(f, kitani, "kk1", kitaniKey)
	admin := signIn(t, f, "ad", Admin)
	for _, id := range []string{"k2", "kk1"} {
		status, body := admin.call("POST", "/keys/"+id+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, srv.URL))
		want(t, "set proxy "+id+" "+body, status, 200)
	}

	// Kitani (daily requests): 1 warm-up + 1 retried (2 sends to upstream) = 3 total.
	resp, _ := f.chat(ktAbliterated)
	want(t, "kitani warm-up", resp.StatusCode, 200)
	f.used()
	dropAfterForward.Store(true)
	resp, _ = f.chat(ktAbliterated)
	want(t, "kitani retry ok", resp.StatusCode, 200)
	want(t, "kitani upstream got 2 sends", f.used(), "main,main")
	want(t, "kitani counted 3 requests", f.rt.quota.UsedReqs(f.rt.catalog.Get(kitani), ktAbliterated, ""), 3)

	// Inferway (daily tokens): 1 warm-up (actual 25) + 1st sent (guess) + 2nd sent (actual 25).
	resp, _ = f.chat(iwModel)
	want(t, "inferway warm-up", resp.StatusCode, 200)
	afterWarm := f.rt.quota.Used(inferway)
	f.used()
	dropAfterForward.Store(true)
	resp, _ = f.chat(iwModel)
	want(t, "inferway retry ok", resp.StatusCode, 200)
	want(t, "inferway upstream got 2 sends", f.used(), "main,main")
	want(t, "inferway counted both sends", f.rt.quota.Used(inferway) > afterWarm+7+3*inferwayOutputCost, true)
}

// Finding 5: "Retry proxies now" and saving a corrected proxy must lift only
// proxy-caused pauses immediately, without clearing provider-asked rests.
func TestRetryProxiesNowIsImmediateWithRotation(t *testing.T) {
	var failProxy atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failProxy.Load() {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		req := r.Clone(r.Context())
		req.RequestURI = ""
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		maps.Copy(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	t.Run("retry proxies now clears proxy pause immediately and preserves rate rests", func(t *testing.T) {
		f := rotating(setup(t, always, func(c *Config) { c.SharedLimit = true }), uncensoredLabs, "k3")
		admin := signIn(t, f, "ad", Admin)
		failProxy.Store(true)
		status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, proxy.URL))
		want(t, "set proxy "+body, status, 200)

		// k1 hits proxy_failed (sets proxy skip + 15 s proxy pause); k3 answers.
		resp, _ := f.chat("a")
		want(t, "k3 covers", resp.StatusCode, 200)
		// Put a 1 h provider-asked rest on k3 so only k1 could serve.
		f.rt.limiter.Ensure("b#k3", scoped(uncensoredLabs, "k3"), 10, 2, 10, 2)
		f.rt.limiter.Rest("a#k3", time.Hour)
		f.rt.limiter.Rest("b#k3", time.Hour)
		failProxy.Store(false)

		status, _ = admin.call("POST", "/keys/proxy/wake", "{}")
		want(t, "wake proxies", status, 200)
		f.used()
		resp, body = f.chat("a")
		want(t, "k1 answers immediately after retry: "+body, resp.StatusCode, 200)
		want(t, "used k1", f.used(), "main")
		_, _, accounts := f.rt.limiter.Status()
		want(t, "k3 provider rest preserved", accounts[scoped(uncensoredLabs, "k3")].BlockedSeconds > 3500, true)
	})

	t.Run("saving a corrected proxy clears only that key proxy pause immediately", func(t *testing.T) {
		f := rotating(setup(t, always, func(c *Config) { c.SharedLimit = true }), uncensoredLabs, "k3")
		admin := signIn(t, f, "ad", Admin)
		status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, deadProxyURL(t, "u", "p")))
		want(t, "set dead proxy "+body, status, 200)

		resp, _ := f.chat("a")
		want(t, "k3 covers", resp.StatusCode, 200)
		f.rt.limiter.Ensure("b#k3", scoped(uncensoredLabs, "k3"), 10, 2, 10, 2)
		f.rt.limiter.Rest("a#k3", time.Hour)
		f.rt.limiter.Rest("b#k3", time.Hour)
		failProxy.Store(false)

		status, body = admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, proxy.URL))
		want(t, "save corrected proxy "+body, status, 200)
		f.used()
		resp, body = f.chat("a")
		want(t, "k1 answers immediately after saving proxy: "+body, resp.StatusCode, 200)
		want(t, "used k1", f.used(), "main")
		_, _, accounts := f.rt.limiter.Status()
		want(t, "k3 provider rest preserved", accounts[scoped(uncensoredLabs, "k3")].BlockedSeconds > 3500, true)
	})

	t.Run("proxy wake keeps a provider rest on the same key", func(t *testing.T) {
		l := NewLimiter(time.Minute, 5)
		l.Ensure("a#k1", "p#k1", 10, 2, 10, 2)
		l.Ensure("b#k1", "p#k1", 10, 2, 10, 2)
		l.Rest("a#k1", time.Hour)
		l.Rest("b#k1", time.Hour)
		l.BlockProxy("a#k1", defaultPause)
		l.WakeProxies("p#k1")
		_, _, accounts := l.Status()
		want(t, "proxy pause cleared", l.accounts["p#k1"].proxyBlockedUntil.IsZero(), true)
		want(t, "still resting for 1h", accounts["p#k1"].BlockedSeconds > 3500, true)
	})
}
