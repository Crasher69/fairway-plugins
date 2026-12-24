//go:build wasip1

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	fairway "github.com/Crasher69/fairway/plugin-sdk"

	"github.com/Crasher69/fairway-plugins/internal/countries"
)

const (
	// hideAfterDays — истёкшие дольше этого на странице не показываем:
	// продлевать их уже никто не будет.
	hideAfterDays = 7
)

var (
	cfg settings
	// last — последняя удачная выгрузка для страницы плагина.
	last *snapshot
	// lastErr — ошибка последней синхронизации.
	lastErr string
	// every — интервал из настроек. Первый тик приходит через firstTick,
	// чтобы прокси появились сразу после включения, а не через интервал:
	// в Init на сеть времени мало (30 с на всё).
	every time.Duration
	first = true
)

const firstTick = 10 * time.Second

type snapshot struct {
	At       time.Time
	All      []apiProxy
	Balance  *money
	Currency string
	Report   report
}

func init() {
	fairway.Register(fairway.Plugin{
		Init: func(raw json.RawMessage) error {
			s, interval, err := parseSettings(raw)
			if err != nil {
				return err
			}
			cfg, every = s, interval
			fairway.Logf("proxy-store: sync every %s, list %q", every, s.List)
			return fairway.Every(firstTick)
		},
		Tick: func() error {
			if first {
				first = false
				if err := fairway.Every(every); err != nil {
					return err
				}
			}
			_, err := syncNow()
			return err
		},
		Call: call,
	})
}

func syncNow() (report, error) {
	r, err := doSync()
	if err != nil {
		lastErr = err.Error()
		return r, err
	}
	lastErr = ""
	return r, nil
}

func doSync() (report, error) {
	api := client{cfg, fairway.Fetch}
	all, err := api.fetchAll()
	if err != nil {
		return report{}, err
	}
	current, err := fairway.GetConfig()
	if err != nil {
		return report{}, err
	}
	proxies, lists, r := plan(current, all, cfg, time.Now())
	for _, w := range r.Warnings {
		fairway.Warnf("%s", w)
	}
	if r.changed() {
		if _, err := fairway.EditConfig(fairway.ConfigEdit{Proxies: &proxies, Lists: &lists}); err != nil {
			return r, fmt.Errorf("config: %w", err)
		}
		fairway.Logf("proxy-store: %s", r)
	}
	var env account
	if err := api.request("getbalance", nil, nil, &env); err != nil || env.Balance == nil {
		fairway.Warnf("proxy-store: balance unavailable: %v", err)
		env = account{}
	}
	last = &snapshot{At: time.Now(), All: all, Balance: env.Balance, Currency: env.Currency, Report: r}
	return r, nil
}

// row — прокси на странице плагина.
type row struct {
	ID      int64  `json:"id"`
	Address string `json:"address"`
	Scheme  string `json:"scheme"`
	Country string `json:"country"`
	// CountryRU — название страны по-русски, для русской панели.
	CountryRU string   `json:"country_ru,omitempty"`
	Descr     string   `json:"descr,omitempty"`
	DateEnd   string   `json:"date_end"`
	DaysLeft  float64  `json:"days_left"`
	State     string   `json:"state"` // active, grace, gone, inactive
	Lists     []string `json:"lists"`
}

func call(method string, params json.RawMessage) (any, error) {
	switch method {
	case "list":
		if last == nil {
			if _, err := syncNow(); err != nil {
				return nil, err
			}
		}
		return listView()
	case "sync":
		if _, err := syncNow(); err != nil {
			return nil, err
		}
		return listView()
	case "price", "renew":
		ids, err := parseIDs(params)
		if err != nil {
			return nil, err
		}
		return renewal(ids, method == "renew")
	}
	return nil, fmt.Errorf("unknown method %q", method)
}

func parseIDs(params json.RawMessage) ([]int64, error) {
	var p struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	if len(p.IDs) == 0 {
		return nil, errors.New("no proxies selected")
	}

	if last == nil {
		return nil, errors.New("not synced yet")
	}
	available := map[int64]bool{}
	for _, item := range last.All {
		available[int64(item.ID)] = true
	}
	for _, id := range p.IDs {
		if !available[id] {
			return nil, fmt.Errorf("unknown or duplicate proxy %d", id)
		}
		delete(available, id)
	}
	return p.IDs, nil
}

func renewal(ids []int64, pay bool) (any, error) {
	api := client{cfg, fairway.Fetch}
	r, err := api.renewal(ids, pay)
	if err != nil {
		return nil, err
	}
	if r.Currency == "" {
		r.Currency = last.Currency
	}
	if pay {
		if _, err := syncNow(); err != nil {
			fairway.Warnf("proxy-store: sync after renew: %v", err)
		}
	}
	return map[string]any{"renewed": r.Count, "price": r.Price, "currency": r.Currency}, nil
}

func listView() (any, error) {
	current, err := fairway.GetConfig()
	if err != nil {
		return nil, err
	}
	member := make(map[string][]string)
	for _, l := range current.Lists {
		for _, id := range l.Proxies {
			member[id] = append(member[id], l.Name)
		}
	}
	now := time.Now()
	rows := make([]row, 0, len(last.All))
	for _, p := range last.All {
		st, end, err := classify(p, now, cfg.GraceDays)
		code := strings.ToUpper(p.Country)
		r := row{ID: int64(p.ID), Country: code, CountryRU: countries.RU[code], Descr: p.Comment, Scheme: scheme(p),
			Address: fmt.Sprintf("%s:%d", p.IP, p.Port), Lists: member[fairwayID(p.ID)]}
		if err == nil {
			if now.Sub(end) > hideAfterDays*24*time.Hour {
				continue
			}
			r.DateEnd = end.Format(time.RFC3339)
			r.DaysLeft = end.Sub(now).Hours() / 24
			r.State = [...]string{"active", "grace", "gone", "inactive"}[st]
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].DateEnd < rows[j].DateEnd })
	return map[string]any{
		"synced_at":  last.At,
		"error":      lastErr,
		"report":     last.Report,
		"grace_days": cfg.GraceDays,
		"period":     renewPeriod,
		"balance":    last.Balance,
		"currency":   last.Currency,
		"proxies":    rows,
	}, nil
}
