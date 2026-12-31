package main

import (
	"encoding/json"
	"io"
	"reflect"
	"testing"
)

// Whatever the client's formatting, the provider must get the same values.
func TestBodyIsRebuiltExactly(t *testing.T) {
	in := ` { "model" : "auto-free" , "mess\u0061ges":[ {"role":"system","content":"a \"}]{[\\"},
	  {"content":[{"type":"text","text":"é ☃ \\\" ,:"}],"role":"user"} ], "n":1 ,"temperature":-1.5e+2,
	  "flag":true,"none":null,"empty":{},"list":[],"max_tokens":7,"route":"x","n":1 } `
	r, err := ParseRequest(chatPath, "a", []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	body, length := r.Body("m:free", 5)
	out, _ := io.ReadAll(body)
	want(t, "length", len(out), length)
	var got, exp map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	json.Unmarshal([]byte(in), &exp)
	exp["model"], exp["max_tokens"] = "m:free", 5.0
	delete(exp, "route")
	if !reflect.DeepEqual(got, exp) {
		t.Errorf("got %v\nwant %v", got, exp)
	}
	want(t, "conversation found", r.hasConversation, true)
}

func TestBadBodies(t *testing.T) {
	for _, in := range []string{``, `[]`, `{`, `{"model":"a"}x`, `{"model":1}`, `null`, `"{}"`} {
		if _, err := ParseRequest(chatPath, "a", []byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add(`{"model":"a","messages":[{"role":"user","content":"hi"}],"tools":[ ]}`)
	f.Add(`{"model":"a","input":"x","stream":true}`)
	f.Fuzz(func(t *testing.T, in string) {
		r, err := ParseRequest(chatPath, "a", []byte(in))
		if err != nil {
			return
		}
		body, _ := r.Body("m", 10)
		out, _ := io.ReadAll(body)
		if !json.Valid(out) {
			t.Errorf("invalid body %q from %q", out, in)
		}
	})
}

func TestOnlyMessageContentCountsAsAnImage(t *testing.T) {
	const url = `{"url":"data:image/png;base64,AAAA"}`
	for name, c := range map[string]struct {
		path, body string
		images     bool
	}{
		"chat image":      {chatPath, `{"model":"x","messages":[{"role":"user","content":[{"type":"text","text":"see"},{"type":"image_url","image_url":` + url + `}]}]}`, true},
		"responses image": {"/responses", `{"model":"x","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}]}`, true},
		"bare item":       {"/responses", `{"model":"x","input":[{"type":"input_image","image_url":"https://example.com/a.png"}]}`, true},
		"tool result":     {"/responses", `{"model":"x","input":[{"type":"function_call_output","call_id":"1","output":[{"type":"input_image","image_url":"https://example.com/a.png"}]}]}`, true},
		"tool parameter":  {chatPath, `{"model":"x","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":{"type":"object","properties":{"image_url":{"type":"string"}},"required":["image_url"]}}}]}`, false},
		"a mention":       {chatPath, `{"model":"x","messages":[{"role":"user","content":"send an \"image_url\""}]}`, false},
		"a tool call":     {chatPath, `{"model":"x","messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"look","arguments":"{\"image_url\":\"a\"}"}}]}]}`, false},
	} {
		r, err := ParseRequest(c.path, "one", []byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		want(t, name, r.Images, c.images)
	}
}
