package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	fairway "github.com/Crasher69/fairway/plugin-sdk"
)

const renewPeriod = 30

type client struct {
	settings
	fetch func(fairway.Request) (*fairway.Response, error)
}

func (c client) request(method string, q url.Values, payload, result any) error {
	req := fairway.Request{URL: "https://proxy-store.com/api/v2/" + method, Method: "GET", ViaFairway: c.ViaFairway,
		Headers: map[string][]string{"Accept": {"application/json"}, "Authorization": {"Bearer " + c.APIKey}}}
	if len(q) > 0 {
		req.URL += "?" + q.Encode()
	}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		req.Method = "POST"
		req.Body = b
		req.Headers["Content-Type"] = []string{"application/json"}
	}
	resp, err := c.fetch(req)
	// После сбоя POST деньги уже могли списаться.
	if err != nil && req.Method == "GET" && req.ViaFairway && c.DirectFallback {
		req.ViaFairway = false
		resp, err = c.fetch(req)
	}
	if err != nil {
		return fmt.Errorf("proxy-store %s: %s", method, redact(err.Error(), c.APIKey))
	}
	var env struct {
		Status         bool
		ErrorID        int `json:"error_id"`
		Error, Message string
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil || resp.Status/100 != 2 {
		return fmt.Errorf("proxy-store %s: unexpected response (HTTP %d)", method, resp.Status)
	}
	if !env.Status {
		return fmt.Errorf("proxy-store %s: error %d: %s", method, env.ErrorID, redact(strings.TrimSpace(env.Error+" "+env.Message), c.APIKey))
	}
	if err := json.Unmarshal(resp.Body, result); err != nil {
		return fmt.Errorf("proxy-store %s: invalid response: %w", method, err)
	}
	return nil
}

type proxyPage struct {
	List []apiProxy
	Meta struct {
		TotalCount             *int
		PageCount, CurrentPage int
	} `json:"_meta"`
}

// Удаление пропавших прокси безопасно только после полной выгрузки.
func (c client) fetchAll() ([]apiProxy, error) {
	var all []apiProxy
	seen := map[num]bool{}
	total, pages := 0, 0
	for page := 1; ; page++ {
		q := url.Values{"proxy_type": {"server"}, "state": {"all"}, "nokey": {"1"}, "page": {strconv.Itoa(page)}, "per-page": {"100"}}
		var p proxyPage
		if err := c.request("getproxy", q, nil, &p); err != nil {
			return nil, err
		}
		m := p.Meta
		if p.List == nil || m.TotalCount == nil || m.CurrentPage != page {
			return nil, fmt.Errorf("getproxy: invalid page %d", page)
		}
		if page == 1 {
			total, pages = *m.TotalCount, m.PageCount
		}
		if total == 0 && len(p.List) == 0 && (pages == 0 || pages == 1) {
			return nil, nil
		}
		if total != *m.TotalCount || pages != m.PageCount || pages < page || len(p.List) == 0 {
			return nil, fmt.Errorf("getproxy: inconsistent page %d", page)
		}
		for _, item := range p.List {
			if item.ID <= 0 || seen[item.ID] || item.IP == "" || item.Port < 1 || item.Port > 65535 || (item.Type != "http" && item.Type != "socks") || item.UnixtimeEnd <= 0 {
				return nil, fmt.Errorf("getproxy: invalid or duplicate proxy %d", item.ID)
			}
			seen[item.ID] = true
		}
		all = append(all, p.List...)
		if page == pages && len(all) == total {
			return all, nil
		}
		if page == pages || len(all) >= total {
			return nil, fmt.Errorf("getproxy: expected %d proxies, got %d", total, len(all))
		}
	}
}

type account struct {
	Balance  *money `json:"balance"`
	Currency string `json:"currency"`
}
type receipt struct {
	account
	Price  *money `json:"price"`
	Count  num    `json:"count"`
	Period num    `json:"period"`
}

func (c client) renewal(ids []int64, pay bool) (receipt, error) {
	var r receipt
	var err error
	if pay {
		err = c.request("prolong", nil, map[string]any{"proxy_type": "server", "ids": ids, "period": renewPeriod}, &r)
	} else {
		list := make([]string, len(ids))
		for i, id := range ids {
			list[i] = strconv.FormatInt(id, 10)
		}
		err = c.request("getpriceprolong", url.Values{"proxy_type": {"server"}, "ids": {strings.Join(list, ",")}, "period": {strconv.Itoa(renewPeriod)}}, nil, &r)
	}
	if err != nil {
		return r, err
	}
	if r.Price == nil || *r.Price < 0 || r.Period != renewPeriod || int(r.Count) != len(ids) {
		return r, fmt.Errorf("unexpected renewal details")
	}
	return r, nil
}
