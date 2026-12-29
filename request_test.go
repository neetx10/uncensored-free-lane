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
