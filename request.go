package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Request is a parsed call. Its fields point into the original body, which is
// therefore held only once while waiting and across retries.
type Request struct {
	Path            string
	Model           string
	Stream          bool
	fields          [][]byte // the other members, as "key":value
	size            int      // bytes in fields
	outputField     string
	output          int
	Tools, Images   bool
	Audio           bool // no free model takes it
	Context         int  // estimated input tokens
	Conversation    [16]byte
	Hash            [32]byte
	hasConversation bool
}

var outputFields = []string{"max_completion_tokens", "max_tokens", "max_output_tokens"}

var includeUsage = []byte(`"stream_options":{"include_usage":true}`)

func ParseRequest(path, agent string, raw []byte) (*Request, error) {
	r := &Request{Path: path}
	var members []member
	seen := map[string]int{}
	err := each(raw, '{', func(m member) bool {
		if i, ok := seen[m.key]; ok {
			members[i] = m // the last one wins, as in most JSON readers
			return true
		}
		seen[m.key] = len(members)
		members = append(members, m)
		return len(members) <= 100
	})
	if err != nil || len(members) > 100 {
		return nil, errors.New("the request body must be a JSON object")
	}
	value := func(key string) []byte {
		if i, ok := seen[key]; ok {
			return members[i].value
		}
		return nil
	}
	if json.Unmarshal(value("model"), &r.Model) != nil || r.Model == "" || len(r.Model) > 120 {
		return nil, errors.New("set model to " + autoModel + " or a free model ID")
	}
	_ = json.Unmarshal(value("stream"), &r.Stream)
	for _, f := range outputFields {
		var n float64
		if json.Unmarshal(value(f), &n) == nil && n > 0 && r.outputField == "" {
			r.outputField, r.output = f, int(min(n, 1<<30))
		}
	}
	tools := value("tools")
	r.Tools = len(tools) > 0 && tools[0] == '[' && len(bytes.TrimSpace(tools[1:len(tools)-1])) > 0
	list := value("messages")
	if list == nil {
		list = value("input")
	}
	r.Conversation, r.hasConversation = conversationKey(agent, list)
	r.Audio = hasAudio(list)

	// Other gateways use these to pick models; they never influence routing.
	drop := append([]string{"model", "models", "route", "provider"}, outputFields...)
	for _, m := range members {
		if !slices.Contains(drop, m.key) {
			r.fields = append(r.fields, m.raw)
		}
	}
	if r.Stream && path == chatPath && value("stream_options") == nil {
		r.fields = append(r.fields, includeUsage) // for token counts
	}
	images := 0
	h := sha256.New()
	h.Write([]byte(path + " " + r.Model))
	for _, f := range r.fields {
		r.size += len(f)
		r.Images = r.Images || bytes.Contains(f, []byte(`"image_url"`)) || bytes.Contains(f, []byte(`"input_image"`))
		images += imageBytes(f)
		h.Write(f)
	}
	h.Sum(r.Hash[:0])
	r.Context = (r.size - images) / 4 // rough; the provider checks exactly
	return r, nil
}

var comma, closing = []byte(","), []byte("}")

// Body is the request for one model, built without copying the large parts.
func (r *Request) Body(model string, maxOutput int) (io.Reader, int64) {
	name, _ := json.Marshal(model)
	head := append([]byte(`{"model":`), name...)
	if r.outputField != "" {
		n := r.output
		if maxOutput > 0 {
			n = min(n, maxOutput) // more than the free tier allows would be refused
		}
		head = append(head, `,"`+r.outputField+`":`+strconv.Itoa(n)...)
	}
	parts := []io.Reader{bytes.NewReader(head)}
	for _, f := range r.fields {
		parts = append(parts, bytes.NewReader(comma), bytes.NewReader(f))
	}
	parts = append(parts, bytes.NewReader(closing))
	return io.MultiReader(parts...), int64(len(head) + r.size + len(r.fields) + 1)
}

// imageBytes is the size of inline images, which do not count as text.
func imageBytes(b []byte) (n int) {
	for {
		i := bytes.Index(b, []byte("data:image/"))
		if i < 0 {
			return n
		}
		b = b[i:]
		end := bytes.IndexByte(b, '"')
		if end < 0 {
			return n + len(b)
		}
		n, b = n+end, b[end:]
	}
}

// hasAudio reports whether a message carries audio. A tool or a text that only
// names these types does not count.
func hasAudio(list []byte) (found bool) {
	// Looking first avoids walking large conversations that cannot hold any.
	if !bytes.Contains(list, []byte(`"input_audio"`)) && !bytes.Contains(list, []byte(`"audio_url"`)) {
		return false
	}
	var look func(item []byte)
	look = func(item []byte) {
		_ = each(item, '{', func(m member) bool {
			switch m.key {
			case "type":
				var kind string
				_ = json.Unmarshal(m.value, &kind)
				found = found || kind == "input_audio" || kind == "audio_url"
			case "content":
				_ = each(m.value, '[', func(part member) bool {
					look(part.value)
					return !found
				})
			}
			return !found
		})
	}
	// The Responses API takes parts as items too, not only inside messages.
	_ = each(list, '[', func(m member) bool {
		look(m.value)
		return !found
	})
	return found
}

// conversationKey identifies a conversation by its agent and first user message,
// which stay the same as it grows.
func conversationKey(agent string, list []byte) (key [16]byte, ok bool) {
	var first []byte
	if len(list) > 0 && list[0] == '"' {
		first = list // Responses API with a plain string
	} else {
		_ = each(list, '[', func(m member) bool {
			var role string
			var content []byte
			_ = each(m.value, '{', func(f member) bool {
				switch f.key {
				case "role":
					_ = json.Unmarshal(f.value, &role)
				case "content":
					content = f.value
				}
				return true
			})
			if !strings.EqualFold(role, "user") {
				return true
			}
			first = content
			return false
		})
	}
	if len(first) == 0 {
		return key, false
	}
	h := sha256.New()
	h.Write([]byte(agent + "\x00"))
	h.Write(first)
	copy(key[:], h.Sum(nil))
	return key, true
}
