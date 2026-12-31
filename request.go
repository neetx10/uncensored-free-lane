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

type reqField struct {
	key        string
	value, raw []byte
}

// Request is a parsed call. Its fields point into the original body, which is
// therefore held only once while waiting and across retries.
type Request struct {
	Path            string
	Model           string
	Stream          bool
	fields          []reqField // the other members, as "key":value
	size            int        // bytes in fields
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
	r.Audio = hasPart(list, "input_audio", "audio_url")
	r.Images = hasPart(list, "image_url", "input_image")

	// Other gateways use these to pick models; they never influence routing.
	drop := append([]string{"model", "models", "route", "provider"}, outputFields...)
	for _, m := range members {
		if !slices.Contains(drop, m.key) {
			r.fields = append(r.fields, reqField{key: m.key, value: m.value, raw: m.raw})
		}
	}
	if r.Stream && path == chatPath && value("stream_options") == nil {
		r.fields = append(r.fields, reqField{key: "stream_options", value: includeUsage[len(`"stream_options":`):], raw: includeUsage}) // for token counts
	}
	images := 0
	h := sha256.New()
	h.Write([]byte(path + " " + r.Model))
	for _, f := range r.fields {
		r.size += len(f.raw)
		images += imageBytes(f.raw)
		h.Write(f.raw)
	}
	h.Sum(r.Hash[:0])
	r.Context = (r.size - images) / 4 // rough; the provider checks exactly
	return r, nil
}

var comma, closing = []byte(","), []byte("}")

// Body is the request for one model, built without copying the large parts.
func (r *Request) Body(model string, maxOutput int) (io.Reader, int64) {
	return r.BodyFor(model, maxOutput, nil)
}

// BodyFor builds the request for one model. When allow is non-nil (for funded
// accounts where unknown fields could incur charges), only allow-listed fields
// are forwarded, tools are restricted to client "function" tools, and
// stream_options is sent only as include_usage.
func (r *Request) BodyFor(model string, maxOutput int, allow map[string]bool) (io.Reader, int64) {
	name, _ := json.Marshal(model)
	head := append([]byte(`{"model":`), name...)
	if r.outputField != "" {
		n := r.output
		if maxOutput > 0 {
			n = min(n, maxOutput) // more than the free tier allows would be refused
		}
		head = append(head, `,"`+r.outputField+`":`+strconv.Itoa(n)...)
	}
	if allow != nil && r.Path == chatPath {
		head = append(head, `,"usage":{"include":true}`...) // so the reply says what it cost
	}
	parts := []io.Reader{bytes.NewReader(head)}
	length := len(head) + 1
	keptTools := false
	hasTools := false
	if allow != nil {
		for _, f := range r.fields {
			if f.key == "tools" {
				hasTools = true
				_, n := filterFunctionTools(f.value)
				keptTools = n > 0
			}
		}
	}
	for _, f := range r.fields {
		raw := f.raw
		if allow != nil {
			if !allow[f.key] {
				continue
			}
			switch f.key {
			case "stream_options":
				if !r.Stream || r.Path != chatPath {
					continue
				}
				raw = includeUsage
			case "tools":
				filtered, n := filterFunctionTools(f.value)
				if n == 0 {
					continue
				}
				raw = filtered
			case "tool_choice":
				if hasTools && !keptTools || !toolChoiceAllowed(f.value) {
					continue
				}
			}
		}
		parts = append(parts, bytes.NewReader(comma), bytes.NewReader(raw))
		length += 1 + len(raw)
	}
	parts = append(parts, bytes.NewReader(closing))
	return io.MultiReader(parts...), int64(length)
}

func filterFunctionTools(raw []byte) ([]byte, int) {
	var kept [][]byte
	err := each(raw, '[', func(m member) bool {
		if isFunction(m.value) {
			kept = append(kept, m.value)
		}
		return true
	})
	if err != nil || len(kept) == 0 {
		return nil, 0
	}
	var buf bytes.Buffer
	buf.WriteString(`"tools":[`)
	for i, item := range kept {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(item)
	}
	buf.WriteByte(']')
	return buf.Bytes(), len(kept)
}

// toolChoiceAllowed accepts a word such as "auto", or a function by name.
func toolChoiceAllowed(val []byte) bool {
	return len(val) > 0 && val[0] == '"' || isFunction(val)
}

// isFunction reports whether a tool or tool_choice object is a function and
// nothing else. JSON readers disagree on which of two "type" keys counts, and
// some ignore their case, so an object with more than one is refused.
func isFunction(obj []byte) bool {
	var typ string
	types := 0
	err := each(obj, '{', func(f member) bool {
		if strings.EqualFold(f.key, "type") {
			types++
			_ = json.Unmarshal(f.value, &typ)
		}
		return true
	})
	return err == nil && types == 1 && typ == "function"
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

// hasPart reports whether a message carries a part of one of these types. A tool
// definition or a text that only names them does not count: an agent with a tool
// that takes an image_url would otherwise never reach a text-only model.
func hasPart(list []byte, kinds ...string) (found bool) {
	// Looking first avoids walking large conversations that cannot hold any.
	if !slices.ContainsFunc(kinds, func(kind string) bool { return bytes.Contains(list, []byte(`"`+kind+`"`)) }) {
		return false
	}
	var look func(item []byte)
	look = func(item []byte) {
		_ = each(item, '{', func(m member) bool {
			switch m.key {
			case "type":
				var kind string
				_ = json.Unmarshal(m.value, &kind)
				found = found || slices.Contains(kinds, kind)
			case "content", "output": // the Responses API puts a tool's result in output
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
