package main

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Request bodies can be megabytes, so they are split into slices of the
// original bytes instead of being decoded into copies.

var errNotJSON = errors.New("not the expected JSON")

type member struct {
	key        string
	raw, value []byte // raw is "key":value
}

// skipValue returns the index just past the JSON value starting at i. b must be
// valid JSON.
func skipValue(b []byte, i int) int {
	depth := 0
	for i < len(b) {
		switch b[i] {
		case '"':
			for i++; b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			i++
			if depth == 0 {
				return i
			}
			continue
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i // the end of the enclosing value
			}
			if depth--; depth == 0 {
				return i + 1
			}
		case ',', ':', ' ', '\t', '\r', '\n':
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return i
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n' || b[i] == ',' || b[i] == ':') {
		i++
	}
	return i
}

// each calls f for every member of an object or element of an array, until it
// returns false. For arrays the member has no key.
func each(b []byte, open byte, f func(member) bool) error {
	b = bytes.TrimSpace(b)
	if len(b) < 2 || b[0] != open || !json.Valid(b) {
		return errNotJSON
	}
	end := len(b) - 1
	for i := skipSpace(b, 1); i < end; i = skipSpace(b, i) {
		var m member
		start := i
		if open == '{' {
			i = skipValue(b, i)
			if json.Unmarshal(b[start:i], &m.key) != nil {
				return errNotJSON
			}
			i = skipSpace(b, i)
		}
		v := i
		i = skipValue(b, i)
		m.raw, m.value = b[start:i], b[v:i]
		if !f(m) {
			break
		}
	}
	return nil
}
