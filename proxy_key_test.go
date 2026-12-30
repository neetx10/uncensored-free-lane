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
)

func TestParseAndMaskProxyURL(t *testing.T) {
	u, err := parseProxyURL("   ")
	want(t, "empty ok", err == nil && u == nil, true)

	valid := []struct {
		in, masked string
	}{
		{"http://proxy.example:8080", "http://proxy.example:8080"},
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
		"http://host:65536",
		"http://host/path",
		"http://host?a=1",
		"http://host#frag",
		"http://bad host:8080",
		"http://host:8080\nfoo",
		"http://" + strings.Repeat("a", 520) + ":8080",
	}
	for _, raw := range invalid {
		if _, err := parseProxyURL(raw); err == nil {
			t.Errorf("parseProxyURL(%q) should have failed", raw)
		}
	}

	pu, _ := url.Parse("http://al:p%40w@proxy.example:8080")
	redacted := redactProxyErr(errors.New("dial http://al:p%40w@proxy.example:8080 failed: p@w"), pu)
	if strings.Contains(redacted, "al:") || strings.Contains(redacted, "p%40w") || strings.Contains(redacted, "p@w") {
		t.Errorf("credentials leaked in redacted error: %q", redacted)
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
