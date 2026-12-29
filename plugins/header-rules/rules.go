package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type settings struct {
	Rules []rule `json:"rules"`
}

type rule struct {
	Enabled   bool   `json:"enabled"`
	Domain    string `json:"domain"`
	Exclude   string `json:"exclude,omitempty"`
	Path      string `json:"path,omitempty"`
	Method    string `json:"method,omitempty"`
	Status    string `json:"status,omitempty"`
	Side      string `json:"side"`
	When      string `json:"when,omitempty"`
	Condition string `json:"condition,omitempty"`
	Match     string `json:"match,omitempty"`
	Action    string `json:"action"`
	Header    string `json:"header"`
	Value     string `json:"value,omitempty"`
}

type compiled struct {
	rule
	index      int
	exclusions []string
	pathRE     *regexp.Regexp
}

type ruleset []compiled

var token = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
var statusPattern = regexp.MustCompile("^[1-5]([0-9]{2}|xx)$")
var label = regexp.MustCompile("^[a-z0-9_][a-z0-9_-]*$")

func mask(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "*" {
		return s, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String(), nil
	}
	for _, part := range strings.Split(strings.TrimPrefix(s, "*."), ".") {
		if !label.MatchString(part) || len(part) > 63 || strings.HasSuffix(part, "-") {
			return "", fmt.Errorf("invalid domain mask %q", s)
		}
	}
	return s, nil
}

func matches(m, host string) bool {
	return m == "*" || host == m || strings.HasPrefix(m, "*.") && strings.HasSuffix(host, m[1:])
}

func validValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] == 127 || v[i] < 32 && v[i] != '\t' {
			return false
		}
	}
	return true
}

func (c *compiled) prepare() error {
	var err error
	if c.Domain, err = mask(c.Domain); err != nil {
		return err
	}
	for _, part := range strings.Fields(strings.ReplaceAll(c.Exclude, ",", " ")) {
		m, err := mask(part)
		if err != nil {
			return err
		}
		c.exclusions = append(c.exclusions, m)
	}
	if c.Side != "request" && c.Side != "response" {
		return fmt.Errorf("invalid side")
	}
	if c.Method == "*" {
		c.Method = ""
	}
	c.Method = strings.ToUpper(c.Method)
	if c.Method != "" && !token.MatchString(c.Method) {
		return fmt.Errorf("invalid method")
	}
	if c.Status != "" && (c.Side != "response" || !statusPattern.MatchString(c.Status)) {
		return fmt.Errorf("expected response status like 200 or 2xx")
	}
	if c.Path != "" && c.Path != "*" {
		if len(c.Path) > 1024 || !strings.HasPrefix(c.Path, "/") || strings.ContainsAny(c.Path, "?#") {
			return fmt.Errorf("expected /path/* without query or fragment")
		}
		c.pathRE, err = regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(c.Path), "\\*", ".*") + "$")
		if err != nil {
			return err
		}
	}
	if !token.MatchString(c.Header) || !validValue(c.Value) || !validValue(c.Match) {
		return fmt.Errorf("invalid header or value")
	}
	c.Header = textproto.CanonicalMIMEHeaderKey(c.Header)
	switch c.Header {
	case "Host", "Content-Length", "Transfer-Encoding", "Trailer", "Proxy-Authorization", "Connection", "Proxy-Connection", "Keep-Alive", "Upgrade", "Te", "Content-Encoding":
		return fmt.Errorf("managed header %s", c.Header)
	}
	switch c.Action {
	case "delete", "set", "add":
	default:
		return fmt.Errorf("invalid action")
	}
	switch c.Condition {
	case "":
		if c.When != "" || c.Match != "" {
			return fmt.Errorf("missing condition")
		}
	case "present", "absent", "equals", "contains":
		if !token.MatchString(c.When) {
			return fmt.Errorf("expected condition header")
		}
		c.When = textproto.CanonicalMIMEHeaderKey(c.When)
	default:
		return fmt.Errorf("invalid condition")
	}
	return nil
}

func parse(raw []byte) (settings, ruleset, error) {
	var s settings
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, nil, err
	}
	if dec.Decode(new(any)) != io.EOF || len(s.Rules) > 512 || len(raw) > 512<<10 {
		return s, nil, fmt.Errorf("expected up to 512 rules and 512 KiB")
	}
	var rules ruleset
	for i, r := range s.Rules {
		c := compiled{rule: r, index: i}
		if err := c.prepare(); err != nil {
			return s, nil, fmt.Errorf("#%d: %w", i+1, err)
		}
		if r.Enabled {
			rules = append(rules, c)
		}
	}
	// При одной маске сохраняем порядок строк из редактора.
	sort.SliceStable(rules, func(i, j int) bool { return specificity(rules[i].Domain) < specificity(rules[j].Domain) })
	return s, rules, nil
}

func specificity(m string) int {
	if m == "*" {
		return 0
	}
	if strings.HasPrefix(m, "*.") {
		return strings.Count(m, ".")
	}
	return 1 + strings.Count(m, ".")
}

func (c *compiled) accepts(host, path, method, status string, h map[string][]string) bool {
	if !matches(c.Domain, host) || c.Method != "" && c.Method != method || c.pathRE != nil && !c.pathRE.MatchString(path) {
		return false
	}
	for _, m := range c.exclusions {
		if matches(m, host) {
			return false
		}
	}
	if c.Status != "" && c.Status != status && c.Status != status[:1]+"xx" {
		return false
	}
	values, ok := h[c.When]
	switch c.Condition {
	case "":
		return true
	case "present":
		return ok
	case "absent":
		return !ok
	}
	for _, v := range values {
		if c.Condition == "equals" && c.Match == v || c.Condition == "contains" && strings.Contains(v, c.Match) {
			return true
		}
	}
	return false
}

func (rules ruleset) apply(side, rawURL, method string, code int, h map[string][]string) []int {
	if len(rules) == 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	status := strconv.Itoa(code)
	var hits []int
	for i := range rules {
		c := &rules[i]
		if c.Side != side || !c.accepts(host, path, method, status, h) {
			continue
		}
		switch c.Action {
		case "delete":
			delete(h, c.Header)
		case "set":
			h[c.Header] = []string{c.Value}
		case "add":
			h[c.Header] = append(h[c.Header], c.Value)
		}
		hits = append(hits, c.index)
	}
	return hits
}
