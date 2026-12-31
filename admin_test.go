package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type browser struct {
	t    *testing.T
	f    *fixture
	http *http.Client
}

func (b *browser) call(method, path, body string) (int, string) {
	b.t.Helper()
	req, _ := http.NewRequest(method, b.f.url+"/admin/api"+path, strings.NewReader(body))
	req.Header.Set("X-Requested-With", "freelane")
	resp, err := b.http.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

const testPassword = "correct horse battery"

func signIn(t *testing.T, f *fixture, name string, role Role) *browser {
	t.Helper()
	hash, _ := HashPassword(testPassword)
	if err := f.rt.store.Update(func(st *State) error { return SaveUser(st, name, role, hash) }); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	b := &browser{t, f, &http.Client{Jar: jar}}
	status, body := b.call("POST", "/login", `{"user":"`+name+`","password":"`+testPassword+`"}`)
	want(t, "sign in "+body, status, 200)
	return b
}

func TestRoles(t *testing.T) {
	f := setup(t, always)
	users := map[Role]*browser{Admin: signIn(t, f, "ad", Admin), Operator: signIn(t, f, "op", Operator), Viewer: signIn(t, f, "vi", Viewer)}
	cases := []struct {
		method, path, body string
		min                Role
	}{
		{"GET", "/overview", "", Viewer},
		{"GET", "/providers", "", Viewer},
		{"GET", "/logs", "", Viewer},
		{"GET", "/usage", "", Viewer},
		{"POST", "/agents/nobody/pause", "", Operator},
		{"POST", "/agents/nobody/resume", "", Operator},
		{"DELETE", "/agents/nobody", "", Operator},
		{"POST", "/agents/nobody/rotate", "", Operator},
		{"POST", "/agents/nobody/limit", `{"hourly_limit":5}`, Operator},
		{"POST", "/agents", `{"name":"bad name!"}`, Operator},
		{"POST", "/models/reset", `{"id":"a"}`, Operator},
		{"POST", "/models/enable", `{"id":"a","enabled":true}`, Admin},
		{"POST", "/models/order", `{"order":["a"]}`, Admin},
		{"POST", "/spend-stop/clear", "", Admin},
		{"GET", "/keys", "", Admin},
		{"POST", "/keys", `{}`, Admin},
		{"DELETE", "/keys/none", "", Admin},
		{"POST", "/keys/none/proxy", `{}`, Admin},
		{"POST", "/keys/proxy/test", `{}`, Admin},
		{"POST", "/keys/proxy/wake", "", Operator},
		{"POST", "/keys/rotation", `{"provider":"uncensoredlabs","on":true}`, Admin},
		{"POST", "/keys/none/activate", "", Admin},
		{"GET", "/users", "", Admin},
		{"POST", "/users", `{}`, Admin},
		{"DELETE", "/users/none", "", Admin},
		{"GET", "/audit", "", Admin},
	}
	for _, c := range cases {
		for role, b := range users {
			status, _ := b.call(c.method, c.path, c.body)
			want(t, string(role)+" "+c.method+" "+c.path+" allowed", status != 403 && status != 401, role.Allows(c.min))
		}
	}
}

func TestSignInProtection(t *testing.T) {
	f := setup(t, always)
	b := signIn(t, f, "ad", Admin)

	req, _ := http.NewRequest("POST", f.url+"/admin/api/agents", strings.NewReader(`{"name":"x"}`))
	resp, _ := b.http.Do(req) // no X-Requested-With, as from another site
	want(t, "cross-site", resp.StatusCode, 403)

	anon := &browser{t, f, &http.Client{}}
	status, _ := anon.call("GET", "/overview", "")
	want(t, "anonymous", status, 401)
	for range maxFailures {
		status, _ = anon.call("POST", "/login", `{"user":"ad","password":"wrong-password"}`)
		want(t, "wrong", status, 401)
	}
	status, _ = anon.call("POST", "/login", `{"user":"ad","password":"`+testPassword+`"}`)
	want(t, "locked", status, 429)
}

func TestSessionsEnd(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	viewer := signIn(t, f, "vi", Viewer)
	admin.call("POST", "/users", `{"name":"vi","role":"viewer","password":"another long password"}`)
	status, _ := viewer.call("GET", "/overview", "")
	want(t, "password reset ends session", status, 401)

	status, _ = admin.call("DELETE", "/users/ad", "")
	want(t, "last admin stays", status, 400)
	status, _ = admin.call("POST", "/users", `{"name":"ad","role":"viewer"}`)
	want(t, "last admin keeps role", status, 400)

	admin.call("POST", "/logout", "")
	status, _ = admin.call("GET", "/overview", "")
	want(t, "signed out", status, 401)
}

func TestProviderKeysAreEncrypted(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	secret := "ul_very_secret_value_9876"
	status, body := admin.call("POST", "/keys", `{"provider":"uncensoredlabs","label":"second","key":"`+secret+`"}`)
	want(t, "add "+body, status, 200)
	_, list := admin.call("GET", "/keys", "")
	want(t, "listed by last four", strings.Contains(list, `"last4":"9876"`), true)
	want(t, "never returned", strings.Contains(list, "secret"), false)
	want(t, "cipher never returned", strings.Contains(list, "cipher"), false)
	st, _ := f.rt.store.View()
	want(t, "adding does not switch", st.Active[uncensoredLabs], "k1")

	files, _ := filepath.Glob(filepath.Join(f.dir, "*"))
	for _, name := range files {
		data, _ := os.ReadFile(name)
		if strings.Contains(string(data), "secret_value") || strings.Contains(string(data), providerKey) {
			t.Errorf("%s holds a key in plain text", name)
		}
	}
	other, _ := NewVault(strings.Repeat("cd", 32))
	_, err := other.Open(st.ProviderKeys[1].ID, st.ProviderKeys[1].Cipher)
	want(t, "wrong master key", err != nil, true)

	status, _ = admin.call("POST", "/keys", `{"provider":"uncensoredlabs","label":"no","key":"ul_rejected_key_0000"}`)
	want(t, "rejected key", status, 400)
}

func TestAgentKeyLifecycle(t *testing.T) {
	f := setup(t, always)
	op := signIn(t, f, "op", Operator)
	status, body := op.call("POST", "/agents", `{"name":"hermes-2"}`)
	want(t, "create", status, 200)
	f.key = strings.Split(body, `"`)[3]
	resp, _ := f.chat("auto-free")
	want(t, "new key works", resp.StatusCode, 200)
	op.call("POST", "/agents/hermes-2/pause", "")
	resp, _ = f.chat("auto-free")
	want(t, "paused", resp.StatusCode, 403)
	op.call("POST", "/agents/hermes-2/resume", "")
	resp, _ = f.chat("auto-free")
	want(t, "resumed", resp.StatusCode, 200)
	op.call("DELETE", "/agents/hermes-2", "")
	resp, _ = f.chat("auto-free")
	want(t, "removed", resp.StatusCode, 401)
}

func TestUnifiedKey(t *testing.T) {
	f := setup(t, always)
	var first, again string
	f.rt.store.Update(func(st *State) error { first = EnsureUnifiedKey(st); return nil })
	f.rt.store.Update(func(st *State) error { again = EnsureUnifiedKey(st); return nil })
	want(t, "made once", fmt.Sprint(first != "", again == ""), "true true")
	f.key = first
	resp, _ := f.chat("auto-free")
	want(t, "works", resp.StatusCode, 200)

	op := signIn(t, f, "op", Operator)
	status, body := op.call("POST", "/agents/unified/rotate", "")
	want(t, "rotate", status, 200)
	resp, _ = f.chat("auto-free")
	want(t, "old key stops", resp.StatusCode, 401)
	f.key = strings.Split(body, `"`)[3]
	resp, _ = f.chat("auto-free")
	want(t, "new key works", resp.StatusCode, 200)
}

func TestDashboardFiles(t *testing.T) {
	f := setup(t, always)
	for _, p := range []string{"/", "/app.js", "/style.css"} {
		resp, _ := f.do("GET", p, "")
		want(t, p, resp.StatusCode, 200)
		want(t, p+" policy", strings.HasPrefix(resp.Header.Get("Content-Security-Policy"), "default-src 'self'"), true)
	}

	// Proxies are asked not to add anything to the page.
	resp, _ := f.do("GET", "/", "")
	want(t, "page caching", resp.Header.Get("Cache-Control"), "no-cache, no-transform")

	// Search engines are told to leave every address out.
	for _, p := range []string{"/", "/app.js", "/health", "/v1/models", "/admin/api/overview", "/missing"} {
		resp, body := f.do("GET", p, "")
		want(t, p+" robots", resp.Header.Get("X-Robots-Tag"), "noindex, nofollow")
		if p == "/" {
			want(t, "page robots", strings.Contains(body, `<meta name="robots" content="noindex, nofollow">`), true)
		}
	}

	// The page names its files by their content, so an update changes their URLs.
	_, page := f.do("GET", "/", "")
	for _, name := range []string{"app.js", "style.css"} {
		_, body := f.do("GET", "/"+name, "")
		url := fmt.Sprintf("%s?v=%x", name, sha256.Sum256([]byte(body)))
		url = url[:len(name)+len("?v=")+12]
		want(t, "page asks for "+url, strings.Contains(page, `"`+url+`"`), true)
		resp, _ := f.do("GET", "/"+url, "")
		want(t, url, resp.StatusCode, 200)
	}
}

func TestPlainHTTPThroughCloudflareIsRedirected(t *testing.T) {
	direct := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, trust := range []bool{true, false} {
		f := setup(t, always, func(c *Config) { c.TrustProxy = trust })
		get := func(method, path, visitor string) *http.Response {
			req, _ := http.NewRequest(method, f.url+path, nil)
			req.Host = "router.example"
			if visitor != "" {
				req.Header.Set("Cf-Visitor", visitor)
			}
			resp, err := direct.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp
		}
		plain := get("GET", "/admin/api/setup?x=1", `{"scheme":"http"}`)
		if !trust {
			want(t, "no proxy, no redirect", plain.StatusCode, 200)
			continue
		}
		want(t, "redirected", plain.StatusCode, 308)
		want(t, "to", plain.Header.Get("Location"), "https://router.example/admin/api/setup?x=1")
		want(t, "API too", get("POST", "/v1/chat/completions", `{"scheme":"http"}`).StatusCode, 308)
		want(t, "over HTTPS", get("GET", "/health", `{"scheme":"https"}`).StatusCode, 200)
		want(t, "over the private network", get("GET", "/health", "").StatusCode, 200)
	}
}

func TestHourlyLimitCanBeChanged(t *testing.T) {
	f := setup(t, always)
	admin := signIn(t, f, "ad", Admin)
	set := func(body string) int {
		status, _ := admin.call("POST", "/agents/one/limit", body)
		return status
	}
	for _, bad := range []string{`{}`, `{"hourly_limit":0}`, `{"hourly_limit":-1}`, `{"hourly_limit":100001}`} {
		want(t, "refused "+bad, set(bad), 400)
	}
	want(t, "set", set(`{"hourly_limit":1}`), 200)
	resp, _ := f.chat("a")
	want(t, "first", resp.StatusCode, 200)
	resp, _ = f.chat("a")
	want(t, "over the limit", resp.StatusCode, 403)

	want(t, "raised", set(`{"hourly_limit":50}`), 200)
	admin.call("POST", "/agents/one/resume", "")
	resp, _ = f.chat("a")
	want(t, "same key works again", resp.StatusCode, 200)
	_, body := admin.call("GET", "/audit", "")
	want(t, "audited", strings.Contains(body, "set hourly limit to 50"), true)
}
