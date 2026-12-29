package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type settings struct {
	Rules []rule `json:"rules"`
	Limit int64  `json:"limit"` // MiB
}
type condition struct {
	Field   string `json:"field"`
	Op      string `json:"op"`
	Value   string `json:"value"`
	Exclude bool   `json:"exclude"`
	pattern *regexp.Regexp
}
type rule struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Enabled    bool        `json:"enabled"`
	Host       string      `json:"host"`
	Method     string      `json:"method"`
	Conditions []condition `json:"conditions"`
	Action     string      `json:"action"`
	Folder     string      `json:"folder"`
	File       string      `json:"file"`
	TTL        int64       `json:"ttl"`
	Headers    bool        `json:"headers"`
	Session    bool        `json:"session"`
	Query      string      `json:"query"`
	Params     string      `json:"params"`
	Content    string      `json:"content"`
	Stale      bool        `json:"stale"`
	Background bool        `json:"background"`
	version    string
}
type request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

var idPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
var separators = regexp.MustCompile(`[|,\s]+`)

func validPath(p string) bool {
	if len(p) > 220 || strings.ContainsAny(p, `\:*?"<>|`) || strings.ContainsAny(p, "\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
	}
	return true
}
func parse(raw json.RawMessage) (settings, error) {
	var s settings
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return s, err
		}
	}
	if s.Limit == 0 {
		s.Limit = 51200
	}
	if s.Limit < 1 || s.Limit > 1048576 || len(s.Rules) > 512 {
		return s, fmt.Errorf("limit: 1–1048576 MiB, max 512 rules")
	}
	seen := map[string]bool{}
	for i := range s.Rules {
		r := &s.Rules[i]
		r.Host = strings.ToLower(strings.TrimSpace(r.Host))
		r.Name = strings.TrimSpace(r.Name)
		if strings.ContainsAny(r.Content, "\x00\r\n") {
			return s, fmt.Errorf("#%d: invalid content type", i+1)
		}
		r.Folder = strings.TrimSuffix(r.Folder, "/")
		bare := strings.TrimPrefix(r.Host, "*.")
		if !idPattern.MatchString(r.ID) || seen[r.ID] || r.Name == "" || len(r.Name) > 160 || bare == "" || r.Host != "*" && strings.ContainsAny(bare, "*/: ?#@") || r.TTL < 0 || r.TTL > 3153600000 {
			return s, fmt.Errorf("#%d: invalid id, name, host or TTL", i+1)
		}
		seen[r.ID] = true
		switch r.Action {
		case "cache", "local", "bypass":
		default:
			return s, fmt.Errorf("#%d: action", i+1)
		}
		if r.Method == "" {
			r.Method = "GET"
		}
		if r.Method != "GET" && r.Action == "cache" {
			return s, fmt.Errorf("#%d: cache requires GET", i+1)
		}
		if r.Action == "local" && r.File == "" || r.File != "" && !validPath(r.File) || r.Folder != "" && !validPath(r.Folder) {
			return s, fmt.Errorf("#%d: invalid relative path", i+1)
		}
		switch r.Query {
		case "", "all", "none", "ignore", "only":
		default:
			return s, fmt.Errorf("#%d: query mode", i+1)
		}
		exact := false
		for j := range r.Conditions {
			c := &r.Conditions[j]
			switch c.Field {
			case "url", "path", "uri", "extension", "query", "param":
			default:
				return s, fmt.Errorf("#%d: condition", i+1)
			}
			if c.Value == "" || len(c.Value) > 8192 {
				return s, fmt.Errorf("#%d: empty or long value", i+1)
			}
			if c.Field == "url" && c.Op == "eq" && !c.Exclude {
				exact = true
			}
			switch c.Op {
			case "eq", "contains", "prefix", "suffix":
			case "glob":
				var err error
				c.pattern, err = regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(c.Value), `\*`, ".*") + "$")
				if err != nil {
					return s, err
				}
			default:
				return s, fmt.Errorf("#%d: operator", i+1)
			}
		}
		if r.Action == "cache" && r.File != "" && !exact {
			return s, fmt.Errorf("#%d: use an exact URL for a named cache file", i+1)
		}
		copy := *r
		copy.Name = ""
		copy.TTL = 0
		copy.Stale = false
		copy.Background = false
		data, _ := json.Marshal(copy)
		r.version = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return s, nil
}

func (c condition) matches(u *url.URL) bool {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	var v string
	switch c.Field {
	case "url":
		v = u.String()
	case "path":
		v = path
	case "uri":
		v = u.RequestURI()
	case "query":
		v = u.RawQuery
	case "param":
		k, val, has := strings.Cut(c.Value, "=")
		for _, x := range u.Query()[k] {
			if !has || x == val {
				return true
			}
		}
		return false
	case "extension":
		for _, ext := range separators.Split(strings.ToLower(c.Value), -1) {
			if ext != "" && strings.HasSuffix(strings.ToLower(path), "."+strings.TrimPrefix(ext, ".")) {
				return true
			}
		}
		return false
	}
	switch c.Op {
	case "eq":
		return v == c.Value
	case "prefix":
		return strings.HasPrefix(v, c.Value)
	case "suffix":
		return strings.HasSuffix(v, c.Value)
	case "glob":
		return c.pattern.MatchString(v)
	}
	return strings.Contains(v, c.Value)
}
func (r rule) matches(u *url.URL, method string) bool {
	h := strings.ToLower(u.Hostname())
	if !r.Enabled || r.Method != "*" && r.Method != method || r.Host != "*" && h != r.Host && !(strings.HasPrefix(r.Host, "*.") && strings.HasSuffix(h, r.Host[1:])) {
		return false
	}
	for _, c := range r.Conditions {
		if c.matches(u) == c.Exclude {
			return false
		}
	}
	return true
}
func (r rule) key(u *url.URL) string {
	v := *u
	switch r.Query {
	case "none":
		v.RawQuery = ""
		v.ForceQuery = false
	case "only", "ignore":
		names := map[string]bool{}
		for _, name := range separators.Split(r.Params, -1) {
			names[name] = true
		}
		var parts []string
		for _, item := range strings.Split(v.RawQuery, "&") {
			name, _, _ := strings.Cut(item, "=")
			k, err := url.QueryUnescape(name)
			if err != nil {
				return u.String()
			}
			if names[k] == (r.Query == "only") {
				parts = append(parts, item)
			}
		}
		v.RawQuery = strings.Join(parts, "&")
	}
	return v.String()
}

func (s settings) plan(req request) (any, error) {
	u, err := url.Parse(req.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid HTTP URL")
	}
	if u.Scheme == "http" && u.Port() == "80" || u.Scheme == "https" && u.Port() == "443" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	var first any
	var matches []string
	for _, r := range s.Rules {
		if !r.matches(u, req.Method) {
			continue
		}
		matches = append(matches, r.Name)
		if first == nil {
			first = map[string]any{
				"id": r.ID, "name": r.Name, "version": r.version, "key": r.key(u),
				"action": r.Action, "file": r.File, "folder": r.Folder,
				"headers": r.Headers, "ttl": r.TTL, "session": r.Session, "content": r.Content,
				"stale": r.Stale, "background": r.Background, "limit": s.Limit,
			}
		}
	}
	return map[string]any{"cache": first, "matches": matches}, nil
}
