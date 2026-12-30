package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAndMaskProxyURL(t *testing.T) {
	u, err := parseProxyURL("   ")
	want(t, "empty ok", err == nil && u == nil, true)

	valid := []struct {
		in, masked string
	}{
		{"http://proxy.example:8080", "http://proxy.example:8080"},
		{"HTTP://PROXY.EXAMPLE:8080", "http://proxy.example:8080"},
		{"HTTPS://proxy.example/", "https://proxy.example"},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"},
		{"socks5h://alice:s3cr3t@host.example:1080", "socks5h://***@host.example:1080"},
		{"http://onlyuser@host.example:3128", "http://***@host.example:3128"},
		{"socks5://[::1]:1080", "socks5://[::1]:1080"},
	}
	for _, c := range valid {
		u, err := parseProxyURL(c.in)
		if err != nil {
			t.Fatalf("parseProxyURL(%q) failed: %v", c.in, err)
		}
		want(t, c.in, maskProxyURL(u), c.masked)
	}

	invalid := []string{
		"ftp://host:21",
		"host:8080",
		"http://",
		"http://host:0",
		"http://host:/",
		"http://host:65536",
		"http://host/path",
		"http://host?a=1",
		"http://host#frag",
		"http://bad host:8080",
		"http://host\u00a0:8080",
		"http://host:8080\nfoo",
		"socks5://" + strings.Repeat("u", 256) + ":pw@host:1080",
		"socks5h://u:" + strings.Repeat("p", 256) + "@host:1080",
		"http://" + strings.Repeat("a", 520) + ":8080",
	}
	for _, raw := range invalid {
		if _, err := parseProxyURL(raw); err == nil {
			t.Errorf("parseProxyURL(%q) should have failed", raw)
		}
	}

	pu, _ := url.Parse("http://al:p%40w@proxy.example:8080")
	b64 := base64.StdEncoding.EncodeToString([]byte("al:p@w"))
	redacted := redactProxyErr(errors.New("dial http://al:p%40w@proxy.example:8080 failed: al:p@w auth="+b64+" p@w"), pu)
	if strings.Contains(redacted, "al:") || strings.Contains(redacted, "p%40w") || strings.Contains(redacted, "p@w") || strings.Contains(redacted, b64) {
		t.Errorf("credentials leaked in redacted error: %q", redacted)
	}
	if !strings.Contains(redacted, "dial ") || !strings.Contains(redacted, "failed:") {
		t.Errorf("short username mangled error message: %q", redacted)
	}
}

type testProxy struct {
	srv   *httptest.Server
	url   string
	hits  atomic.Int32
	mu    sync.Mutex
	auths []string
}

func startHTTPProxy(t *testing.T, status int) *testProxy {
	t.Helper()
	p := &testProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.mu.Lock()
		p.auths = append(p.auths, r.Header.Get("Proxy-Authorization"))
		p.mu.Unlock()
		if status == http.StatusProxyAuthRequired {
			w.WriteHeader(status)
			return
		}
		target := *r.URL
		if target.Scheme == "" || target.Host == "" {
			http.Error(w, "not a forward proxy request", http.StatusBadRequest)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		req.Header.Del("Proxy-Authorization")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(p.srv.Close)
	p.url = p.srv.URL
	return p
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func withCreds(rawURL, user, pass string) string {
	u, _ := url.Parse(rawURL)
	u.User = url.UserPassword(user, pass)
	return u.String()
}

func deadProxyURL(t *testing.T, user, pass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return fmt.Sprintf("http://%s:%s@%s", user, pass, addr)
}

func TestPerKeyProxyEncryptionAndAPI(t *testing.T) {
	p1 := startHTTPProxy(t, 0)
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)

	user, pass := "aliceproxy", "supersecret99"
	rawProxy := withCreds(p1.url, user, pass)
	status, body := admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"proxied","key":"ul_proxied_key_123456","proxy_url":%q}`, rawProxy))
	want(t, "add proxied "+body, status, 200)
	want(t, "checked through proxy", p1.hits.Load() > 0, true)

	_, list := admin.call("GET", "/keys", "")
	want(t, "masked proxy shown", strings.Contains(list, maskProxyURL(mustParseProxy(t, rawProxy))), true)
	want(t, "username hidden", strings.Contains(list, user), false)
	want(t, "password hidden", strings.Contains(list, pass), false)
	want(t, "cipher hidden", strings.Contains(list, "proxy_cipher"), false)

	_, audit := admin.call("GET", "/audit", "")
	want(t, "audit masked", strings.Contains(audit, "***@"), true)
	want(t, "audit hides user", strings.Contains(audit, user), false)
	want(t, "audit hides pass", strings.Contains(audit, pass), false)

	files, _ := filepath.Glob(filepath.Join(f.dir, "*"))
	for _, name := range files {
		data, _ := os.ReadFile(name)
		if strings.Contains(string(data), user) || strings.Contains(string(data), pass) {
			t.Errorf("%s holds proxy credentials in plain text", name)
		}
	}

	st, _ := f.rt.store.View()
	k := st.ProviderKeys[1]
	other, _ := NewVault(strings.Repeat("cd", 32))
	_, err := other.Open(k.ID+":proxy", k.ProxyCipher)
	want(t, "wrong master key", err != nil, true)
	_, err = f.rt.vault.Open(k.ID, k.ProxyCipher)
	want(t, "swapped AAD rejected", err != nil, true)

	status, _ = admin.call("POST", "/keys", `{"provider":"uncensoredlabs","label":"bad","key":"ul_another_key_123456","proxy_url":"ftp://bad:21"}`)
	want(t, "invalid scheme refused on add", status, 400)
	status, _ = admin.call("POST", "/keys/"+k.ID+"/proxy", `{"proxy_url":"not-a-url"}`)
	want(t, "invalid proxy refused on edit", status, 400)

	status, body = admin.call("POST", "/keys/"+k.ID+"/proxy", `{"proxy_url":""}`)
	want(t, "clear proxy "+body, status, 200)
	st, _ = f.rt.store.View()
	want(t, "proxy cleared", st.ProviderKeys[1].ProxyHost == "" && len(st.ProviderKeys[1].ProxyCipher) == 0, true)
}

func TestPerKeyProxyRoutesAndTestEndpoint(t *testing.T) {
	p1 := startHTTPProxy(t, 0)
	p2 := startHTTPProxy(t, 0)
	p407 := startHTTPProxy(t, http.StatusProxyAuthRequired)
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)

	raw1 := withCreds(p1.url, "userone", "secretone")
	raw2 := withCreds(p2.url, "usertwo", "secrettwo")
	status, body := admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"k2","key":%q,"proxy_url":%q}`, providerKey+"_k2", raw2))
	want(t, "add k2 "+body, status, 200)

	st, _ := f.rt.store.View()
	id1, id2 := st.ProviderKeys[0].ID, st.ProviderKeys[1].ID
	status, body = admin.call("POST", "/keys/"+id1+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, raw1))
	want(t, "set proxy k1 "+body, status, 200)
	status, body = admin.call("POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":true}`)
	want(t, "rotation on "+body, status, 200)

	p1.hits.Store(0)
	p2.hits.Store(0)
	for range 4 {
		resp, _ := f.chat("a")
		want(t, "status", resp.StatusCode, 200)
	}
	want(t, "keys alternated", f.used(), "main,k2,main,k2")
	want(t, "proxy1 hit twice", p1.hits.Load(), 2)
	want(t, "proxy2 hit twice", p2.hits.Load(), 2)
	want(t, "proxy1 auth", p1.auths[len(p1.auths)-1], basicAuth("userone", "secretone"))
	want(t, "proxy2 auth", p2.auths[len(p2.auths)-1], basicAuth("usertwo", "secrettwo"))

	// Test saved key proxy, unsaved proxy, key without proxy, and 407 auth failure.
	status, body = admin.call("POST", "/keys/proxy/test", fmt.Sprintf(`{"id":%q}`, id2))
	want(t, "test saved "+body, status, 200)
	want(t, "test saved masked", strings.Contains(body, "***@") && !strings.Contains(body, "secrettwo"), true)

	status, body = admin.call("POST", "/keys/proxy/test", fmt.Sprintf(`{"provider":"uncensoredlabs","proxy_url":%q}`, raw1))
	want(t, "test unsaved "+body, status, 200)

	raw407 := withCreds(p407.url, "baduser", "badsecret407")
	status, body = admin.call("POST", "/keys/proxy/test", fmt.Sprintf(`{"provider":"uncensoredlabs","proxy_url":%q}`, raw407))
	want(t, "test 407 refused", status, 400)
	want(t, "407 explained without leaking creds", strings.Contains(body, "407") && !strings.Contains(body, "badsecret407"), true)

	// Clearing k1's proxy takes effect immediately on the next request.
	status, _ = admin.call("POST", "/keys/"+id1+"/proxy", `{"proxy_url":""}`)
	want(t, "clear k1", status, 200)
	status, _ = admin.call("POST", "/keys/proxy/test", fmt.Sprintf(`{"id":%q}`, id1))
	want(t, "no proxy to test", status, 400)
	p1.hits.Store(0)
	p2.hits.Store(0)
	for range 2 {
		resp, _ := f.chat("a")
		want(t, "status after clear", resp.StatusCode, 200)
	}
	want(t, "k1 now direct", p1.hits.Load(), 0)
	want(t, "k2 still proxied", p2.hits.Load(), 1)
}

func TestPerKeyProxyFailClosed(t *testing.T) {
	p2 := startHTTPProxy(t, 0)
	dead := deadProxyURL(t, "deaduser", "deadsecret99")
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)

	st, _ := f.rt.store.View()
	id1 := st.ProviderKeys[0].ID
	status, body := admin.call("POST", "/keys/"+id1+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, dead))
	want(t, "set dead proxy "+body, status, 200)

	resp, rbody := f.chat("a")
	want(t, "single key fails closed", resp.StatusCode, http.StatusBadGateway)
	want(t, "proxy_failed code", strings.Contains(rbody, `"code":"proxy_failed"`), true)
	want(t, "no leaked secret", strings.Contains(rbody, "deadsecret99"), false)
	want(t, "upstream never touched", f.used(), "")
	rec := f.records()[0]
	want(t, "logged outcome", rec.Outcome, "proxy_failed")
	want(t, "logged attempt result", rec.Attempts[0].Result, "proxy_failed")
	want(t, "logged redacted proxy reason", strings.Contains(rec.Attempts[0].Reason, "proxy http://***@"), true)
	want(t, "log hides user and pass", strings.Contains(rec.Attempts[0].Reason, "deaduser") || strings.Contains(rec.Attempts[0].Reason, "deadsecret99"), false)
	want(t, "exact proxy failure does not poison model health", f.rt.health.Snapshot("a").Failures, 0)

	// auto-free drops sibling models on the active key instead of retrying them or poisoning health.
	resp, _ = f.chat("auto-free")
	want(t, "auto-free fails closed", resp.StatusCode, http.StatusServiceUnavailable)
	autoRec := f.records()[0]
	want(t, "single attempt on active key dead proxy", len(autoRec.Attempts), 1)
	want(t, "auto-free did not poison model a", f.rt.health.Snapshot("a").Failures, 0)
	want(t, "auto-free did not poison model b", f.rt.health.Snapshot("b").Failures, 0)

	// Plain HTTP 407 from a proxy is also logged as proxy_failed without leaking creds.
	p407 := startHTTPProxy(t, http.StatusProxyAuthRequired)
	raw407 := withCreds(p407.url, "bad407user", "bad407secret")
	status, body = admin.call("POST", "/keys/"+id1+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, raw407))
	want(t, "set 407 proxy "+body, status, 200)
	resp, rbody = f.chat("a")
	want(t, "407 fails closed as 502", resp.StatusCode, http.StatusBadGateway)
	want(t, "407 hides secret", strings.Contains(rbody, "bad407secret"), false)
	rec407 := f.records()[0]
	want(t, "407 attempt result", rec407.Attempts[0].Result, "proxy_failed")
	want(t, "407 attempt reason", strings.Contains(rec407.Attempts[0].Reason, "407") && strings.Contains(rec407.Attempts[0].Reason, "***@"), true)
	want(t, "407 log hides creds", strings.Contains(rec407.Attempts[0].Reason, "bad407user") || strings.Contains(rec407.Attempts[0].Reason, "bad407secret"), false)

	// Restore dead proxy for the rotating failover check.
	status, body = admin.call("POST", "/keys/"+id1+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, dead))
	want(t, "restore dead proxy "+body, status, 200)

	raw2 := withCreds(p2.url, "okuser", "okpass")
	status, body = admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"k2","key":%q,"proxy_url":%q}`, providerKey+"_k2", raw2))
	want(t, "add k2 "+body, status, 200)
	status, _ = admin.call("POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":true}`)
	want(t, "rotation on", status, 200)

	p2.hits.Store(0)
	resp, _ = f.chat("a")
	want(t, "healthy key answers", resp.StatusCode, 200)
	want(t, "only k2 reached upstream", f.used(), "k2")
	want(t, "via proxy2", p2.hits.Load(), 1)
	rotRec := f.records()[0]
	want(t, "rotating log records failed proxy attempt", rotRec.Attempts[0].Result, "proxy_failed")
	want(t, "rotating log records redacted reason", strings.Contains(rotRec.Attempts[0].Reason, "proxy http://***@"), true)
	want(t, "rotating log hides dead creds", strings.Contains(rotRec.Attempts[0].Reason, "deaduser") || strings.Contains(rotRec.Attempts[0].Reason, "deadsecret99"), false)
	want(t, "rotating log records healthy attempt", rotRec.Attempts[1].Result, "ok")
	_, logsBody := admin.call("GET", "/logs?errors=1", "")
	want(t, "visible under problems only", strings.Contains(logsBody, `"result":"proxy_failed"`), true)
	_, lanes, _ := f.rt.limiter.Status()
	want(t, "failed key paused briefly", lanes["a#"+id1].BlockedSeconds > 0, true)

	// A corrupt proxy cipher on one rotating key drops only that key, not the whole provider.
	if err := f.rt.store.Update(func(st *State) error {
		st.ProviderKeys[0].ProxyCipher = []byte("corrupt")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.rt.limiter.Wake("")
	p2.hits.Store(0)
	resp, _ = f.chat("a")
	want(t, "healthy key covers unreadable proxy cipher", resp.StatusCode, 200)
	want(t, "only healthy k2 used", f.used(), "k2")
	want(t, "healthy proxy hit", p2.hits.Load(), 1)
}

func TestPostKeyChecksLimitBeforeCallingProxy(t *testing.T) {
	p1 := startHTTPProxy(t, 0)
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)

	if err := f.rt.store.Update(func(st *State) error {
		for i := len(st.ProviderKeys); i < maxKeys; i++ {
			id := fmt.Sprintf("fill-%d", i)
			st.ProviderKeys = append(st.ProviderKeys, ProviderKey{
				ID: id, Provider: uncensoredLabs, Label: id, Last4: "0000", Cipher: f.rt.vault.Seal(id, providerKey),
			})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p1.hits.Store(0)
	status, _ := admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"extra","key":"ul_extra_key_123456","proxy_url":%q}`, p1.url))
	want(t, "full provider rejected", status, 400)
	want(t, "proxy not called when full", p1.hits.Load(), 0)
}

func TestUpstreamDropAfterProxyConnectIsNotProxyFailed(t *testing.T) {
	// Proxy accepts the request, then hijacks and closes the socket with no HTTP response.
	dropping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	t.Cleanup(dropping.Close)

	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	st, _ := f.rt.store.View()
	id1 := st.ProviderKeys[0].ID
	status, body := admin.call("POST", "/keys/"+id1+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, dropping.URL))
	want(t, "set dropping proxy "+body, status, 200)
	status, _ = admin.call("POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":true}`)
	want(t, "rotation on", status, 200)

	resp, _ := f.chat("a")
	want(t, "bad gateway on upstream drop", resp.StatusCode, http.StatusBadGateway)
	rec := f.records()[0]
	want(t, "classified as connection_failed, not proxy_failed", rec.Attempts[0].Result, "connection_failed")
	_, lanes, _ := f.rt.limiter.Status()
	want(t, "healthy proxy key not paused", lanes["a#"+id1].BlockedSeconds, 0)
}

func TestRedactKeepsAddressesAndWholeSecrets(t *testing.T) {
	redact := func(user, pass, msg string) string {
		return redactProxyErr(errors.New(msg), &url.URL{Scheme: "http", Host: "h:1", User: url.UserPassword(user, pass)})
	}
	want(t, "name inside the password", redact("user", "user1234", "bad password user1234"), "bad password ***")
	for _, pass := range []string{":", "/", ""} {
		msg := "dial http://host:8080/x: refused"
		want(t, "short password "+pass+" leaves the address", redact("al", pass, msg), msg)
	}
	want(t, "short password in a URL", redact("al", ":", "http://al:%3A@h:1"), "http://***@h:1")
}

func TestStoredKeysStartCheck(t *testing.T) {
	v, _ := NewVault(strings.Repeat("ab", 32))
	k := ProviderKey{ID: "k1", Label: "main", Cipher: v.Seal("k1", providerKey)}
	for _, stored := range []string{"http://host:", "socks5://" + strings.Repeat("u", 256) + ":pw@host:1080"} {
		k.ProxyCipher = v.Seal("k1:proxy", stored)
		want(t, "an unusable saved proxy still starts", checkStoredKeys(v, []ProviderKey{k}), nil)
	}
	k.ProxyCipher = []byte("corrupt")
	want(t, "an unreadable proxy stops the start", checkStoredKeys(v, []ProviderKey{k}) != nil, true)
	other, _ := NewVault(strings.Repeat("cd", 32))
	k.ProxyCipher = nil
	want(t, "a wrong master key stops the start", checkStoredKeys(other, []ProviderKey{k}) != nil, true)
}

func TestActiveKeyProxyRests(t *testing.T) {
	f := both(setup(t, always))
	admin := signIn(t, f, "ad", Admin)
	setDead := func() {
		status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, deadProxyURL(t, "u", "p")))
		want(t, "set dead proxy "+body, status, 200)
	}
	attempts := func(model string) int {
		f.chat(model)
		return len(f.records()[0].Attempts)
	}
	setDead()
	want(t, "first request finds the dead proxy", attempts("auto-free"), 2)
	want(t, "next one goes straight to the other provider", attempts("auto-free"), 1)
	want(t, "which answered", f.records()[0].Outcome, "ok")
	want(t, "an exact model still fails closed", attempts("a"), 1)
	want(t, "with the proxy named", f.records()[0].Outcome, "proxy_failed")
	setDead()
	want(t, "a proxy saved again is tried at once", attempts("auto-free"), 2)
}

func TestRotatingKeyProxyRests(t *testing.T) {
	f := rotating(setup(t, always), uncensoredLabs, "k3")
	admin := signIn(t, f, "ad", Admin)
	setDead := func(key string) {
		status, body := admin.call("POST", "/keys/"+key+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, deadProxyURL(t, "u", "p")))
		want(t, "set dead proxy "+body, status, 200)
	}
	attempts := func() (n int) {
		f.rt.limiter.Wake("") // as though the short pause had ended
		resp, _ := f.chat("a")
		n = len(f.records()[0].Attempts)
		want(t, "status", resp.StatusCode, 200)
		return n
	}
	setDead("k1")
	want(t, "first request finds the dead proxy", attempts(), 2)
	for range 3 {
		want(t, "later ones skip that key", attempts(), 1)
	}
	want(t, "only the other key answered", f.used(), "k3,k3,k3,k3")
	setDead("k1")
	want(t, "a proxy saved again is tried at once", attempts(), 2)

	status, _ := admin.call("POST", "/keys/wake", "")
	want(t, "wake", status, 200)
	want(t, "so does waking the keys", attempts(), 2)

	// With every proxy down there is nothing else to use, so they are still tried.
	setDead("k3")
	for range 2 {
		f.rt.limiter.Wake("")
		resp, _ := f.chat("a")
		want(t, "fails closed", resp.StatusCode, http.StatusBadGateway)
		rec := f.records()[0]
		want(t, "as a proxy failure", rec.Outcome, "proxy_failed")
		want(t, "after a real attempt", len(rec.Attempts) > 0, true)
	}
}

// The only key with a working proxy is resting after a limit: the request must
// not wait for it while the other key can still be tried.
func TestRestingKeyDoesNotHideTheOtherOne(t *testing.T) {
	f := rotating(setup(t, always), uncensoredLabs, "k3")
	admin := signIn(t, f, "ad", Admin)
	status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, deadProxyURL(t, "u", "p")))
	want(t, "set dead proxy "+body, status, 200)
	f.chat("a")           // k1's proxy fails, then k3 answers
	f.rt.limiter.Wake("") // k1's short pause is over; the proxy is still skipped
	f.rt.limiter.Rest("a#k3", time.Hour)

	start := time.Now()
	f.chat("a")
	want(t, "no wait for the resting key", time.Since(start) < time.Second, true)
	want(t, "the other key is tried", f.records()[0].Outcome, "proxy_failed")
}

// A proxy whose kept connection dies is told apart from a failing model.
func TestDeadReusedProxyConnection(t *testing.T) {
	var drop, die atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dying := die.Load()
		if dying || drop.CompareAndSwap(true, false) {
			if dying {
				srv.Listener.Close() // no new connection either
			}
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		io.Copy(io.Discard, r.Body)
		ok(w)
	}))
	t.Cleanup(srv.Close)
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, srv.URL))
	want(t, "set proxy "+body, status, 200)

	resp, _ := f.chat("a")
	want(t, "through the proxy", resp.StatusCode, 200)
	drop.Store(true)
	resp, _ = f.chat("a")
	want(t, "a stale connection is replaced", resp.StatusCode, 200)
	die.Store(true)
	resp, _ = f.chat("a")
	want(t, "a dead proxy fails closed", resp.StatusCode, http.StatusBadGateway)
	want(t, "as a proxy failure", f.records()[0].Attempts[0].Result, "proxy_failed")
	want(t, "not held against the model", f.rt.health.Snapshot("a").Failures, 0)
}

// connectProxy tunnels HTTPS. When silent it never answers CONNECT.
func connectProxy(t *testing.T, overTLS, silent bool) string {
	release := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if silent {
			<-release
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer up.Close()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go io.Copy(up, conn)
		go func() { <-release; up.Close() }()
		io.Copy(conn, up)
	})
	srv := httptest.NewUnstartedServer(h)
	if overTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs first
	return srv.URL
}

func TestSlowProviderIsNotTheProxy(t *testing.T) {
	// Accepts connections and never starts TLS.
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := stalled.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		stalled.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certs.Close)

	for _, c := range []struct {
		name            string
		overTLS, silent bool
		result          string
		failures        int
	}{
		{"provider stalls behind an HTTP proxy", false, false, "timeout", 1},
		{"provider stalls behind an HTTPS proxy", true, false, "timeout", 1},
		{"proxy never answers", false, true, "proxy_failed", 0},
		{"HTTPS proxy never answers", true, true, "proxy_failed", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, always)
			admin := signIn(t, f, "ad", Admin)
			status, body := admin.call("POST", "/keys/k1/proxy", fmt.Sprintf(`{"proxy_url":%q}`, connectProxy(t, c.overTLS, c.silent)))
			want(t, "set proxy "+body, status, 200)
			f.rt.catalog.Get(uncensoredLabs).base = "https://" + stalled.Addr().String() + "/v1"
			f.rt.catalog.client.Transport.(*http.Transport).TLSClientConfig = certs.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			f.rt.cfg.NonStreamLimit = time.Second
			f.chat("a")
			want(t, "result", f.records()[0].Attempts[0].Result, c.result)
			want(t, "model failures", f.rt.health.Snapshot("a").Failures, c.failures)
		})
	}
}

func TestKeyWithBrokenProxyIsNotSaved(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	for name, proxy := range map[string]string{
		"dead": deadProxyURL(t, "deaduser", "deadsecret99"),
		"407":  withCreds(startHTTPProxy(t, http.StatusProxyAuthRequired).url, "deaduser", "deadsecret99"),
	} {
		status, body := admin.call("POST", "/keys", fmt.Sprintf(`{"provider":"uncensoredlabs","label":"x","key":"ul_extra_key_123456","proxy_url":%q}`, proxy))
		want(t, name+" refused "+body, status, 400)
		want(t, name+" hides the password", strings.Contains(body, "deadsecret99"), false)
	}
	st, _ := f.rt.store.View()
	want(t, "no key saved", len(st.ProviderKeys), 1)
}

func TestProxyTestsAreLimited(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
	}))
	t.Cleanup(slow.Close)
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	body := fmt.Sprintf(`{"provider":"uncensoredlabs","proxy_url":%q}`, slow.URL)

	var running sync.WaitGroup
	for range 4 {
		running.Go(func() { admin.call("POST", "/keys/proxy/test", body) })
	}
	for start := time.Now(); hits.Load() < 4 && time.Since(start) < 5*time.Second; {
		time.Sleep(5 * time.Millisecond)
	}
	status, _ := admin.call("POST", "/keys/proxy/test", body)
	close(release)
	running.Wait()
	want(t, "a fifth test is refused", status, http.StatusTooManyRequests)
	status, out := admin.call("POST", "/keys/proxy/test", body)
	want(t, "slots are freed "+out, status, 200)
}

func TestPerKeySOCKS5hProxy(t *testing.T) {
	const user, pass = "suser", "spass99"
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5(c, user, pass, &hits)
		}
	}()

	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	raw := fmt.Sprintf("socks5h://%s:%s@%s", user, pass, ln.Addr().String())
	status, body := admin.call("POST", "/keys/proxy/test", fmt.Sprintf(`{"provider":"uncensoredlabs","proxy_url":%q}`, raw))
	want(t, "socks5h test "+body, status, 200)

	st, _ := f.rt.store.View()
	status, body = admin.call("POST", "/keys/"+st.ProviderKeys[0].ID+"/proxy", fmt.Sprintf(`{"proxy_url":%q}`, raw))
	want(t, "set socks5h "+body, status, 200)
	// Drop the pooled tunnel from TestProxy so chat must dial SOCKS5h itself.
	f.rt.catalog.client.Transport.(*http.Transport).CloseIdleConnections()
	before := hits.Load()
	resp, _ := f.chat("a")
	want(t, "socks5h chat", resp.StatusCode, 200)
	want(t, "went through socks5h", hits.Load() > before, true)
}

func serveSOCKS5(c net.Conn, wantUser, wantPass string, hits *atomic.Int32) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x02}) // username/password auth

	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(c, authHdr); err != nil || authHdr[0] != 0x01 {
		return
	}
	ub := make([]byte, authHdr[1])
	if _, err := io.ReadFull(c, ub); err != nil {
		return
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(c, plen); err != nil {
		return
	}
	pb := make([]byte, plen[0])
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	if string(ub) != wantUser || string(pb) != wantPass {
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	hits.Add(1)
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(up, c) }()
	_, _ = io.Copy(c, up)
}

func mustParseProxy(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := parseProxyURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
