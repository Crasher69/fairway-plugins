//go:build wasip1

package main

import (
	"encoding/json"
	"fmt"

	fairway "github.com/Crasher69/fairway/plugin-sdk"
)

func main() {}

func init() {
	var current settings
	var rules ruleset
	apply := func(side string, req *fairway.HTTPRequest, status int, h fairway.Header) {
		hits := rules.apply(side, req.URL, req.Method, status, h)
		if len(hits) > 0 {
			// На старом хосте счётчиков нет, правки всё равно должны применяться.
			_ = fairway.Call("hooks.count", hits, nil)
		}
	}
	fairway.Register(fairway.Plugin{
		Init: func(raw json.RawMessage) error {
			var err error
			current, rules, err = parse(raw)
			return err
		},
		Call: func(method string, raw json.RawMessage) (any, error) {
			switch method {
			case "settings":
				return current, nil
			case "validate":
				s, _, err := parse(raw)
				return s, err
			case "counts":
				var counts []uint64
				err := fairway.Call("hooks.counts", nil, &counts)
				return counts, err
			}
			return nil, fmt.Errorf("unknown method %q", method)
		},
		OnRequest: func(req *fairway.HTTPRequest) (*fairway.HTTPResponse, error) {
			apply("request", req, 0, req.Headers)
			return nil, nil
		},
		OnResponse: func(req *fairway.HTTPRequest, resp *fairway.HTTPResponse) error {
			apply("response", req, resp.Status, resp.Headers)
			return nil
		},
	})
}
