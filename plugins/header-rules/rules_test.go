package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func loadRules(t *testing.T, rr ...rule) ruleset {
	t.Helper()
	for i := range rr {
		rr[i].Enabled = true
		if rr[i].Side == "" {
			rr[i].Side = "request"
		}
		if rr[i].Header == "" {
			rr[i].Header = "X-Mode"
		}
	}
	raw, _ := json.Marshal(settings{rr})
	_, rules, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestMasks(t *testing.T) {
	rs := loadRules(t,
		rule{Domain: "api.dev.example.com", Action: "set", Value: "exact"},
		rule{Domain: "*.dev.example.com", Action: "set", Value: "nested"},
		rule{Domain: "*.example.com", Action: "set", Value: "wild"},
		rule{Domain: "*", Action: "set", Value: "base", Exclude: "skip.test, *.skip.test"},
		rule{Domain: "api.dev.example.com", Action: "add", Value: "last"},
		rule{Domain: "example.com", Action: "delete", Header: "X-Other"},
	)
	for _, tc := range []struct {
		host string
		want []string
	}{
		{"example.com", []string{"base"}},
		{"other.example.com", []string{"wild"}},
		{"a.b.dev.example.com", []string{"nested"}},
		{"API.Dev.Example.Com.:444", []string{"exact", "last"}},
		{"notexample.com", []string{"base"}},
		{"a.skip.test", nil}, {"skip.test", nil},
	} {
		h := make(map[string][]string)
		rs.apply("request", "https://"+tc.host, "GET", 0, h)
		if !reflect.DeepEqual(h["X-Mode"], tc.want) {
			t.Errorf("%s: %v", tc.host, h)
		}
	}
}
func TestConditions(t *testing.T) {
	rs := loadRules(t,
		rule{Domain: "*", Action: "set", Value: "ok", Path: "/v1/a.b/*", Method: "post", When: "x-key", Condition: "contains", Match: "second"},
		rule{Domain: "*", Action: "delete", Header: "X-Key", When: "X-Mode", Condition: "equals", Match: "ok"},
		rule{Domain: "*", Side: "response", Status: "2xx", Action: "add", Header: "set-cookie", Value: "b", When: "x-key", Condition: "absent"},
		rule{Domain: "*", Side: "response", Status: "201", Action: "delete", Header: "Server", When: "Server", Condition: "present"},
	)
	h := map[string][]string{"X-Key": {"a", "the second"}}
	url := "https://test/v1/a.b/one/two?x=3"
	if len(rs.apply("request", url, "GET", 0, h)) != 0 || len(rs.apply("request", "https://test/v1/axb/a", "POST", 0, h)) != 0 {
		t.Fatal(h)
	}
	if hits := rs.apply("request", url, "POST", 0, h); !reflect.DeepEqual(hits, []int{0, 1}) || len(h["X-Key"]) != 0 {
		t.Fatal(hits, h)
	}
	h = map[string][]string{"Set-Cookie": {"a"}, "Server": {"test"}}
	if hits := rs.apply("response", url, "POST", 400, h); len(hits) != 0 {
		t.Fatal(hits)
	}
	if hits := rs.apply("response", url, "POST", 201, h); !reflect.DeepEqual(hits, []int{2, 3}) || !reflect.DeepEqual(h["Set-Cookie"], []string{"a", "b"}) || len(h["Server"]) != 0 {
		t.Fatal(hits, h)
	}
}
func TestValidate(t *testing.T) {
	for _, bad := range []string{"bad name", "X:Bad", "Host", "CONTENT-length", "proxy-authorization", "Transfer-Encoding", "Connection"} {
		c := compiled{rule: rule{Domain: "*", Side: "request", Action: "set", Header: bad}}
		if c.prepare() == nil {
			t.Error(bad)
		}
	}
	for _, raw := range []string{
		`{"rules":[{"side":"request","domain":"*","header":"X","action":"set","value":"hello\r\nInjected: bad"}]}`,
		`{"rules":[{"side":"request","domain":"*foo","header":"X","action":"set"}]}`,
		`{"rules":[{"side":"request","domain":"*","header":"X","action":"set","status":"200"}]}`,
		`{"rules":[{"side":"response","domain":"*","header":"X","action":"set","status":"9xx"}]}`,
		`{"rules":[{"side":"request","domain":"*","header":"X","action":"delete","except":"x"}]}`,
	} {
		if _, _, err := parse([]byte(raw)); err == nil {
			t.Error(raw)
		}
	}
	_, rs, err := parse([]byte(`{"rules":[{"enabled":false,"side":"request","domain":"*","header":"X","action":"delete"}]}`))
	if err != nil || len(rs) != 0 {
		t.Fatal(rs, err)
	}
}
