package main

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"testing"
)

func visitor(t *testing.T, f *fixture) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t, f, &http.Client{Jar: jar}}
}

func setupBody(code, user, password string) string {
	b, _ := json.Marshal(map[string]string{"code": code, "user": user, "password": password})
	return string(b)
}

func TestFirstRunSetup(t *testing.T) {
	f := setup(t, always)
	code := f.rt.OpenSetup()
	b := visitor(t, f)
	_, body := b.call("GET", "/setup", "")
	want(t, "offered", strings.Contains(body, `"needed":true`), true)

	status, _ := b.call("POST", "/setup", setupBody("AAAA-AAAA-AAAA-AAAA", "boss", testPassword))
	want(t, "wrong code", status, 403)
	status, body = b.call("POST", "/setup", setupBody(code, "boss", "short"))
	want(t, "short password "+body, status, 400)
	status, body = b.call("POST", "/setup", setupBody(code, "bad name!", testPassword))
	want(t, "bad name "+body, status, 400)
	st, _ := f.rt.store.View()
	want(t, "nothing created yet", len(st.Users), 0)

	// Typed in lower case without dashes.
	status, body = b.call("POST", "/setup", setupBody(strings.ToLower(strings.ReplaceAll(code, "-", "")), "boss", testPassword))
	want(t, "setup "+body, status, 200)
	var out struct{ Key string }
	json.Unmarshal([]byte(body), &out)
	want(t, "unified key returned", strings.HasPrefix(out.Key, "fl_"), true)
	status, _ = b.call("GET", "/users", "")
	want(t, "signed in as admin", status, 200)

	req, _ := http.NewRequest("GET", f.url+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+out.Key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	want(t, "unified key works", resp.StatusCode, 200)

	other := visitor(t, f)
	_, body = other.call("GET", "/setup", "")
	want(t, "closed", strings.Contains(body, `"needed":false`), true)
	status, _ = other.call("POST", "/setup", setupBody(code, "intruder", testPassword))
	want(t, "code works once", status, 409)
}

func TestSetupClosedByCommandLineUser(t *testing.T) {
	f := setup(t, always)
	code := f.rt.OpenSetup()
	signIn(t, f, "ad", Admin)
	status, _ := visitor(t, f).call("POST", "/setup", setupBody(code, "intruder", testPassword))
	want(t, "status", status, 409)
}

func TestSetupGuessingLocksOut(t *testing.T) {
	f := setup(t, always)
	code := f.rt.OpenSetup()
	b := visitor(t, f)
	for range maxFailures {
		b.call("POST", "/setup", setupBody("wrong", "boss", testPassword))
	}
	status, _ := b.call("POST", "/setup", setupBody(code, "boss", testPassword))
	want(t, "locked", status, 429)
}

func TestSetupOnlyOneWinner(t *testing.T) {
	f := setup(t, always)
	code := f.rt.OpenSetup()
	results := make([]int, 4)
	var wg sync.WaitGroup
	for i := range results {
		b := visitor(t, f)
		wg.Go(func() {
			results[i], _ = b.call("POST", "/setup", setupBody(code, "boss"+string(rune('a'+i)), testPassword))
		})
	}
	wg.Wait()
	st, _ := f.rt.store.View()
	want(t, "one admin", len(st.Users), 1)
}
