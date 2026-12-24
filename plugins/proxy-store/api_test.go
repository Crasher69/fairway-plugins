package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	fairway "github.com/Crasher69/fairway/plugin-sdk"
)

func response(body string) (*fairway.Response, error) {
	return &fairway.Response{Status: 200, Body: []byte(body)}, nil
}

func TestPages(t *testing.T) {
	for _, mode := range []string{"ok", "duplicate", "truncated", "wrong page", "no metadata", "failed"} {
		t.Run(mode, func(t *testing.T) {
			n := 0
			c := client{settings{APIKey: "test-key"}, func(r fairway.Request) (*fairway.Response, error) {
				n++
				u, err := url.Parse(r.URL)
				if err != nil || n > 2 || r.Method != "GET" || u.Scheme != "https" || u.Host != "proxy-store.com" || u.Path != "/api/v2/getproxy" || u.Query().Get("page") != fmt.Sprint(n) || u.Query().Get("state") != "all" || u.Query().Get("proxy_type") != "server" || u.Query().Get("nokey") != "1" || strings.Contains(r.URL, "test-key") || r.Headers["Authorization"][0] != "Bearer test-key" {
					t.Fatal(r)
				}
				id, page := n, n
				if n == 2 {
					switch mode {
					case "duplicate":
						id = 1
					case "truncated":
						return response(`{"status":true,"list":[],"_meta":{"currentPage":2,"totalCount":2,"pageCount":2}}`)
					case "wrong page":
						page = 1
					case "no metadata":
						return response(`{"status":true,"list":[]}`)
					case "failed":
						return response(`{"status":false,"error_id":2,"message":"invalid test-key"}`)
					}
				}
				return response(fmt.Sprintf(`{"status":true,"list":[{"id":%d,"ip":"192.0.2.1","port":"3128","user":"u","pass":"p","type":"socks","country":"de","active":1,"unixtime_end":1999999999}],"_meta":{"currentPage":%d,"totalCount":2,"pageCount":2}}`, id, page))
			}}
			all, err := c.fetchAll()
			if mode == "ok" {
				if err != nil || len(all) != 2 || all[1].ID != 2 || all[1].Pass != "p" || scheme(all[0]) != "socks5" {
					t.Fatal(all, err)
				}
			} else if err == nil || all != nil || strings.Contains(err.Error(), "test-key") {
				t.Fatal(all, err)
			}
		})
	}
}

func TestInactive(t *testing.T) {
	a, b := proxy(1, 2), proxy(2, 3)
	a.Active, b.Active = 0, 0
	cfg := &fairway.Config{Proxies: []fairway.Proxy{{ID: "proxy-store-1", Name: "keep"}}}
	got, _, r := plan(cfg, []apiProxy{a, b}, defaults(), now)
	if !reflect.DeepEqual(got, cfg.Proxies) || r.changed() {
		t.Fatal(got, r)
	}
}

func TestRenewal(t *testing.T) {
	ids := []int64{12, 34}
	c := client{defaults(), func(r fairway.Request) (*fairway.Response, error) {
		u, _ := url.Parse(r.URL)
		switch u.Path {
		case "/api/v2/getpriceprolong":
			q := u.Query()
			if r.Method != "GET" || q.Get("ids") != "12,34" || q.Get("period") != "30" || q.Get("proxy_type") != "server" {
				t.Fatal(r)
			}
		case "/api/v2/prolong":
			var v struct {
				IDs    []int64
				Period int
				Type   string `json:"proxy_type"`
			}
			if r.Method != "POST" || json.Unmarshal(r.Body, &v) != nil || !reflect.DeepEqual(v.IDs, ids) || v.Period != 30 || v.Type != "server" {
				t.Fatal(r)
			}
		default:
			t.Fatal(u)
		}
		return response(`{"status":true,"period":30,"count":2,"price":"42.50","currency":"RUB"}`)
	}}
	for _, pay := range []bool{false, true} {
		r, err := c.renewal(ids, pay)
		if err != nil || *r.Price != 42.5 || r.Currency != "RUB" {
			t.Fatal(r, err)
		}
	}
}

func TestFallbackReadOnly(t *testing.T) {
	calls := 0
	c := client{settings{ViaFairway: true, DirectFallback: true, APIKey: "secret"}, func(r fairway.Request) (*fairway.Response, error) {
		calls++
		if r.ViaFairway {
			return nil, errors.New("timeout secret")
		}
		return response(`{"status":true,"balance":0,"currency":"USD"}`)
	}}
	_, err := c.renewal([]int64{1}, true)
	if calls != 1 || err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(calls, err)
	}
	var acc account
	if err := c.request("getbalance", nil, nil, &acc); err != nil || calls != 3 || acc.Balance == nil || *acc.Balance != 0 {
		t.Fatal(acc, err)
	}
}
