//go:build darwin

package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
)

type redactPattern struct {
	match       []byte
	replacement []byte
}

// Both streams use the same immutable patterns, but buffer partial matches independently.
type redactionRules struct {
	patterns map[byte][]redactPattern
	hold     int
}

type redactor struct {
	*redactionRules
	out     io.Writer
	covered int
	buf     []byte
	count   int
}

func (rules *redactionRules) writer(out io.Writer) *redactor {
	return &redactor{redactionRules: rules, out: out}
}

func compileRedactions(values map[string]string) *redactionRules {
	r := &redactionRules{patterns: make(map[byte][]redactPattern)}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		value := values[name]
		if value == "" {
			continue
		}
		replacement := []byte("[REDACTED:" + name + "]")
		raw := []byte(value)
		query := url.QueryEscape(value)
		forms := [][]byte{
			raw,
			[]byte(base64.StdEncoding.EncodeToString(raw)),
			[]byte(base64.RawStdEncoding.EncodeToString(raw)),
			[]byte(base64.URLEncoding.EncodeToString(raw)),
			[]byte(base64.RawURLEncoding.EncodeToString(raw)),
			[]byte(query),
			[]byte(strings.ReplaceAll(query, "+", "%20")),
			[]byte(url.PathEscape(value)),
		}
		// JSON producers differ on HTML escaping and escaping forward slashes.
		for _, profile := range []json.Options{json.DefaultOptionsV2(), jsontext.EscapeForJS(true),
			json.JoinOptions(jsontext.EscapeForHTML(true), jsontext.EscapeForJS(true))} {
			quoted, err := json.Marshal(value, profile)
			if err != nil {
				continue
			}
			content := quoted[1 : len(quoted)-1]
			forms = append(forms, content, bytes.ReplaceAll(content, []byte("/"), []byte("\\/")))
		}
		for _, form := range forms {
			if len(form) == 0 || seen[string(form)] {
				continue
			}
			seen[string(form)] = true
			r.patterns[form[0]] = append(r.patterns[form[0]], redactPattern{form, replacement})
			if len(form) > r.hold {
				r.hold = len(form)
			}
		}
	}
	for _, group := range r.patterns {
		slices.SortStableFunc(group, func(a, b redactPattern) int { return cmp.Compare(len(b.match), len(a.match)) })
	}
	return r
}

func (r *redactor) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	// Keep hold-1 bytes so matches can span writes.
	limit := len(r.buf) - (r.hold - 1)
	if limit < 0 {
		limit = 0
	}
	if err := r.scan(limit); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (r *redactor) Flush() error { return r.scan(len(r.buf)) }

func (r *redactor) scan(limit int) error {
	var out []byte
	i := 0
	for i < len(r.buf) && i < limit {
		// Continue checking starts inside a match. A second credential may
		// extend the covered span, even across the next Write.
		for _, pattern := range r.patterns[r.buf[i]] {
			if len(pattern.match) <= r.covered {
				break
			}
			if bytes.HasPrefix(r.buf[i:], pattern.match) {
				if r.covered == 0 {
					out = append(out, pattern.replacement...)
					r.count++
				}
				r.covered = len(pattern.match)
				break
			}
		}
		if r.covered > 0 {
			r.covered--
		} else {
			out = append(out, r.buf[i])
		}
		i++
	}
	r.buf = append(r.buf[:0], r.buf[i:]...)
	if len(out) == 0 {
		return nil
	}
	n, err := r.out.Write(out)
	if err == nil && n != len(out) {
		return io.ErrShortWrite
	}
	return err
}
