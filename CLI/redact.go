//go:build darwin

package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/url"
	"sort"
)

type redactPattern struct {
	match       []byte
	replacement []byte
}

// redactor 是流式脱敏写入器：为跨写入块的匹配保留最长模式长度减一的尾部。
type redactor struct {
	out      io.Writer
	patterns []redactPattern
	hold     int
	buf      []byte
	count    int
}

func newRedactor(out io.Writer, values map[string]string) *redactor {
	r := &redactor{out: out}
	seen := map[string]bool{}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := values[name]
		if value == "" {
			continue
		}
		replacement := []byte("[REDACTED:" + name + "]")
		raw := []byte(value)
		forms := [][]byte{
			raw,
			[]byte(base64.StdEncoding.EncodeToString(raw)),
			[]byte(base64.RawStdEncoding.EncodeToString(raw)),
			[]byte(base64.URLEncoding.EncodeToString(raw)),
			[]byte(base64.RawURLEncoding.EncodeToString(raw)),
			[]byte(url.QueryEscape(value)),
			[]byte(url.PathEscape(value)),
		}
		for _, form := range forms {
			if len(form) == 0 || seen[string(form)] {
				continue
			}
			seen[string(form)] = true
			r.patterns = append(r.patterns, redactPattern{form, replacement})
			if len(form) > r.hold {
				r.hold = len(form)
			}
		}
	}
	sort.SliceStable(r.patterns, func(i, j int) bool { return len(r.patterns[i].match) > len(r.patterns[j].match) })
	return r
}

func (r *redactor) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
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
		matched := false
		for _, pattern := range r.patterns {
			if bytes.HasPrefix(r.buf[i:], pattern.match) {
				out = append(out, pattern.replacement...)
				r.count++
				i += len(pattern.match)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, r.buf[i])
			i++
		}
	}
	r.buf = append(r.buf[:0], r.buf[i:]...)
	if len(out) == 0 {
		return nil
	}
	_, err := r.out.Write(out)
	return err
}
