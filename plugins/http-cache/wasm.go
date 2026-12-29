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
	fairway.Register(fairway.Plugin{
		Init: func(raw json.RawMessage) error { var err error; current, err = parse(raw); return err },
		Call: func(method string, raw json.RawMessage) (any, error) {
			switch method {
			case "settings":
				return current, nil
			case "validate":
				return parse(raw)
			case "cache.plan":
				var req request
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return current.plan(req)
			}
			return nil, fmt.Errorf("unknown method %q", method)
		},
	})
}
