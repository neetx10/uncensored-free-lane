package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	maxEventLine = 1 << 20
	maxReply     = 8 << 20
	idleTimeout  = 75 * time.Second // the provider sends keep-alives every 15s
)

// tokens counts a reply. cached is the part of in that the provider had cached.
type tokens struct{ in, out, cached int }

// parseUsage reads the last "usage" object in b.
func parseUsage(b []byte, t *tokens) {
	i := bytes.LastIndex(b, []byte(`"usage":`))
	if i < 0 {
		return
	}
	type details struct {
		Cached int `json:"cached_tokens"`
	}
	// Providers name these differently: chat completions, responses and others.
	var u struct {
		Prompt        int     `json:"prompt_tokens"`
		Completion    int     `json:"completion_tokens"`
		Input         int     `json:"input_tokens"`
		Output        int     `json:"output_tokens"`
		PromptDetails details `json:"prompt_tokens_details"`
		InputDetails  details `json:"input_tokens_details"`
		Cached        int     `json:"cached_tokens"`
		CacheHit      int     `json:"prompt_cache_hit_tokens"`
	}
	if json.NewDecoder(bytes.NewReader(b[i+len(`"usage":`):])).Decode(&u) == nil && u.Prompt+u.Completion+u.Input+u.Output > 0 {
		t.in, t.out = max(u.Prompt, u.Input), max(u.Completion, u.Output)
		t.cached = max(u.PromptDetails.Cached, u.InputDetails.Cached, u.Cached, u.CacheHit)
	}
}

// costOf reads what a reply says it was charged, which is at the top or in
// "usage".
func costOf(b []byte) float64 {
	if !bytes.Contains(b, []byte(`"cost"`)) {
		return 0
	}
	var r struct {
		Cost  json.Number `json:"cost"`
		Usage struct {
			Cost json.Number `json:"cost"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(b, &r) // a field of another shape leaves the rest readable
	top, _ := r.Cost.Float64()
	inUsage, _ := r.Usage.Cost.Float64()
	return max(top, inUsage)
}

// eventError reports the error code if an SSE data line says the request failed.
func eventError(line []byte) string {
	if !bytes.Contains(line, []byte(`"error"`)) && !bytes.Contains(line, []byte(`response.failed`)) {
		return ""
	}
	var e struct {
		Type  string `json:"type"`
		Code  string `json:"code"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	data := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
	if json.Unmarshal(data, &e) != nil {
		return ""
	}
	switch {
	case e.Error != nil:
		return cmpOr(e.Error.Code, "error")
	case e.Type == "response.failed" || e.Type == "error":
		return cmpOr(e.Code, e.Type)
	}
	return ""
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// replyError reports a failure sent with status 200, as some providers do after
// a long wait.
func replyError(reply []byte) (code string) {
	_ = each(reply, '{', func(m member) bool {
		if m.key == "error" && len(m.value) > 0 && m.value[0] == '{' {
			var e struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(m.value, &e)
			code = cmpOr(e.Code, "error")
			return false
		}
		return true
	})
	return code
}

// firstData reads a stream up to its first data line, so that a stream which
// fails at once can still be retried on another model.
func firstData(br *bufio.Reader) (head []byte, err error) {
	line := 0 // start of the current line in head
	for {
		part, err := br.ReadSlice('\n')
		head = append(head, part...)
		if err == bufio.ErrBufferFull {
			if len(head) > maxEventLine {
				return nil, errors.New("stream line too long")
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(head[line:], []byte("data:")) {
			if code := eventError(head[line:]); code != "" {
				return nil, errors.New(code)
			}
			return head, nil
		}
		if len(head) > maxEventLine {
			return nil, errors.New("stream sent no data")
		}
		line = len(head)
	}
}

// sniffer watches a passing stream for token counts and errors, one line at a
// time, without keeping the stream.
type sniffer struct {
	line    []byte
	skip    bool // the current line is too long to examine
	tokens  tokens
	cost    float64
	failure string
}

func (s *sniffer) Write(p []byte) {
	for len(p) > 0 {
		part, complete := p, false
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			part, complete = p[:i], true
			p = p[i+1:]
		} else {
			p = nil
		}
		if !s.skip && len(s.line)+len(part) <= 64<<10 {
			s.line = append(s.line, part...)
		} else {
			s.skip = true
		}
		if complete {
			if !s.skip && bytes.HasPrefix(s.line, []byte("data:")) {
				parseUsage(s.line, &s.tokens)
				s.cost = max(s.cost, costOf(s.line[len("data:"):]))
				if code := eventError(s.line); code != "" {
					s.failure = code
				}
			}
			s.line, s.skip = s.line[:0], false
		}
	}
}

var relayHeaders = []string{"Content-Type", "Retry-After", "X-Should-Retry", "X-Request-Id", "X-Diagnostic-Id", "X-Ul-Tier", "X-Ul-Free-Limits"}

func writeHeaders(w http.ResponseWriter, h http.Header, model string, status int) {
	for _, k := range relayHeaders {
		if v := h.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Router-Model", model)
	w.WriteHeader(status)
}

// copyStream relays a stream, flushing as data arrives. broken means the
// provider's side failed; a client that leaves is not an error.
func copyStream(w http.ResponseWriter, br *bufio.Reader, head []byte, s *sniffer, abort func()) (broken bool) {
	flush := http.NewResponseController(w)
	idle := time.AfterFunc(idleTimeout, abort)
	defer idle.Stop()
	buf := make([]byte, 4<<10)
	chunk, err := head, error(nil)
	for {
		if len(chunk) > 0 {
			s.Write(chunk)
			if _, werr := w.Write(chunk); werr != nil {
				return false
			}
			flush.Flush()
		}
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}
		var n int
		n, err = br.Read(buf)
		idle.Reset(idleTimeout)
		chunk = buf[:n]
	}
}
