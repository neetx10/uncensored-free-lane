package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Log is an append-only JSON-lines log in small files, so old entries can be
// dropped by deleting whole files. It never holds entries in memory.
type Log struct {
	dir, prefix       string
	maxFile, maxTotal int64
	maxAge            time.Duration

	mu   sync.Mutex
	f    *os.File
	size int64
	day  string
}

func NewLog(dir, prefix string, maxFile, maxTotal int64, maxAge time.Duration) *Log {
	return &Log{dir: dir, prefix: prefix, maxFile: maxFile, maxTotal: maxTotal, maxAge: maxAge}
}

// files returns the log files, oldest first (names sort by time).
func (l *Log) files() []string {
	m, _ := filepath.Glob(filepath.Join(l.dir, l.prefix+"-*.jsonl"))
	slices.Sort(m)
	return m
}

func (l *Log) Write(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UTC()
	day := now.Format("20060102")
	if l.f == nil || l.day != day || l.size+int64(len(b)) > l.maxFile {
		if l.f != nil {
			l.f.Close()
			l.f = nil
		}
		name := filepath.Join(l.dir, l.prefix+"-"+now.Format("20060102-150405.000000000")+".jsonl")
		f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			slog.Error("cannot open log", "err", err)
			return
		}
		l.f, l.size, l.day = f, 0, day
		l.prune()
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	if err != nil {
		slog.Error("cannot write log", "err", err)
	}
}

func (l *Log) prune() {
	files := l.files()
	var total int64
	sizes := make([]int64, len(files))
	for i, f := range files {
		if fi, err := os.Stat(f); err == nil {
			sizes[i] = fi.Size()
			total += fi.Size()
		}
	}
	// Leave room for the file that is just being started.
	for i, f := range files[:max(len(files)-1, 0)] {
		fi, err := os.Stat(f)
		if err != nil {
			continue
		}
		if total+l.maxFile > l.maxTotal || time.Since(fi.ModTime()) > l.maxAge {
			if os.Remove(f) == nil {
				total -= sizes[i]
			}
		}
	}
}

// Read calls keep with each entry, newest first, until it returns false. It
// reads files backwards in blocks, so only a little memory is used.
func (l *Log) Read(keep func(line []byte) bool) {
	files := l.files()
	buf := make([]byte, 32<<10)
	for i := len(files) - 1; i >= 0; i-- {
		f, err := os.Open(files[i])
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || time.Since(fi.ModTime()) > l.maxAge {
			f.Close()
			continue
		}
		pos := fi.Size()
		var tail []byte // start of a line that continues in the previous block
		for pos > 0 {
			n := min(int64(len(buf)), pos)
			pos -= n
			if _, err := f.ReadAt(buf[:n], pos); err != nil && err != io.EOF {
				break
			}
			block := append(append([]byte{}, buf[:n]...), tail...)
			for {
				at := bytes.LastIndexByte(block, '\n')
				if at < 0 {
					break
				}
				line := block[at+1:]
				block = block[:at]
				if len(line) > 0 && !keep(line) {
					f.Close()
					return
				}
			}
			tail = block
		}
		f.Close()
		if len(tail) > 0 && !keep(tail) {
			return
		}
	}
}

type Attempt struct {
	Model  string `json:"model"`
	Key    string `json:"key,omitempty"` // label, when keys are rotating
	Status int    `json:"status,omitempty"`
	Result string `json:"result"`
	MS     int64  `json:"ms"`
	// What the provider said when it turned a key away, or why a proxy failed.
	RetryAfter int    `json:"retry_after_s,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Record is one request. It never holds prompts or replies.
type Record struct {
	Time      time.Time `json:"time"`
	Agent     string    `json:"agent"`
	Requested string    `json:"requested"`
	Model     string    `json:"model,omitempty"`
	Status    int       `json:"status"`
	Outcome   string    `json:"outcome"`
	WaitMS    int64     `json:"wait_ms"`
	TotalMS   int64     `json:"total_ms"`
	TokensIn  int       `json:"tokens_in"`
	TokensOut int       `json:"tokens_out"`
	// TokensCached is the part of TokensIn the provider had cached.
	TokensCached int       `json:"tokens_cached,omitempty"`
	Attempts     []Attempt `json:"attempts,omitempty"`
}

type Audit struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
}

// failed reports whether the request ended in an error. A caller that gave up
// waiting is not an error of the model or the key.
func (r Record) failed() bool { return r.Status >= 400 && r.Outcome != "client_left" }

// --- daily usage totals ---

type Counter struct {
	Requests  int `json:"requests"`
	Errors    int `json:"errors"`
	TokensIn  int `json:"tokens_in"`
	TokensOut int `json:"tokens_out"`
}

const usageDays = 365

type Usage struct {
	mu    sync.Mutex
	path  string
	days  map[string]map[string]*Counter // day -> "agent model"
	dirty bool
}

func LoadUsage(dir string) *Usage {
	u := &Usage{path: filepath.Join(dir, "usage.json"), days: map[string]map[string]*Counter{}}
	if b, err := os.ReadFile(u.path); err == nil {
		if err := json.Unmarshal(b, &u.days); err != nil {
			slog.Warn("usage totals unreadable; starting again", "err", err)
		}
	}
	return u
}

func (u *Usage) Add(r Record) {
	u.mu.Lock()
	defer u.mu.Unlock()
	day := r.Time.UTC().Format(time.DateOnly)
	if u.days[day] == nil {
		u.days[day] = map[string]*Counter{}
		cutoff := r.Time.UTC().AddDate(0, 0, -usageDays).Format(time.DateOnly)
		maps.DeleteFunc(u.days, func(d string, _ map[string]*Counter) bool { return d < cutoff })
	}
	key := r.Agent + " " + r.Model
	c := u.days[day][key]
	if c == nil {
		c = &Counter{}
		u.days[day][key] = c
	}
	c.Requests++
	if r.failed() {
		c.Errors++
	}
	c.TokensIn += r.TokensIn
	c.TokensOut += r.TokensOut
	u.dirty = true
}

type UsageRow struct {
	Day   string `json:"day"`
	Agent string `json:"agent"`
	Model string `json:"model"`
	Counter
}

// Rows returns the totals for the last n days, newest first.
func (u *Usage) Rows(n int) []UsageRow {
	u.mu.Lock()
	defer u.mu.Unlock()
	cutoff := time.Now().UTC().AddDate(0, 0, 1-n).Format(time.DateOnly)
	rows := []UsageRow{}
	for day, m := range u.days {
		if day < cutoff {
			continue
		}
		for k, c := range m {
			agent, model, _ := strings.Cut(k, " ")
			rows = append(rows, UsageRow{day, agent, model, *c})
		}
	}
	slices.SortFunc(rows, func(a, b UsageRow) int {
		return strings.Compare(b.Day+a.Agent+a.Model, a.Day+b.Agent+b.Model)
	})
	return rows
}

func (u *Usage) Flush() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.dirty {
		return
	}
	if err := writeJSONFile(u.path, u.days); err != nil {
		slog.Error("cannot save usage totals", "err", err)
		return
	}
	u.dirty = false
}
