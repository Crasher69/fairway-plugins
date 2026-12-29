package main

import (
	"encoding/json"
	"testing"
)

func TestRules(t *testing.T) {
	s, err := parse(json.RawMessage(`{"rules":[
 {"id":"a","enabled":true,"name":"API","action":"cache","host":"*.demo.test","query":"ignore","params":"rnd, ts","conditions":[{"field":"uri","op":"contains","value":"api/file?logged"},{"field":"param","op":"eq","value":"skip","exclude":true}]},
 {"id":"b","enabled":true,"name":"Static","action":"cache","host":"*","conditions":[{"field":"extension","op":"eq","value":".js|.css"}]},
 {"id":"c","enabled":true,"name":"Other","action":"bypass","host":"*"}
 ]}`))
	if err != nil {
		t.Fatal(err)
	}
	for u, want := range map[string]string{
		"https://a.demo.test/api/file?logged=1&rnd=1&ts=2": "a",
		"https://demo.test/api/file?logged=1":              "c",
		"https://a.demo.test/api/file?logged=1&skip":       "c",
		"https://other.test/static/main.JS?v=123":          "b",
		"https://other.test/static/index?name=a.css":       "c",
	} {
		result, err := s.plan(request{URL: u})
		if err != nil {
			t.Fatal(err)
		}
		p := result.(map[string]any)["cache"].(map[string]any)
		if p["id"] != want || want == "a" && p["key"] != "https://a.demo.test/api/file?logged=1" {
			t.Fatal(u, p)
		}
	}
}
func TestInvalidRules(t *testing.T) {
	for _, file := range []string{"../data", "C:/folder", "ok.json"} {
		_, err := parse(json.RawMessage(`{"rules":[{"id":"a","enabled":true,"name":"bad","action":"cache","file":"` + file + `","host":"*"}]}`))
		if err == nil {
			t.Fatal(file)
		}
	}
}
