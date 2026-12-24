package main

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	fairway "github.com/Crasher69/fairway/plugin-sdk"
)

var now = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

func proxy(id int64, days float64) apiProxy {
	end := now.Add(time.Duration(days * 24 * float64(time.Hour)))
	return apiProxy{ID: num(id), Active: 1, IP: "10.0.0.1", Port: 8000, User: "u", Pass: "p",
		Type: "http", Country: "de", UnixtimeEnd: num(end.Unix())}
}

func defaults() settings { return settings{List: "proxy-store", GraceDays: 3} }

func ids(proxies []fairway.Proxy) []string {
	var out []string
	for _, p := range proxies {
		out = append(out, p.ID)
	}
	return out
}

func listOf(lists []fairway.List, name string) []string {
	for _, l := range lists {
		if l.Name == name {
			return l.Proxies
		}
	}
	return nil
}

func TestPlanAddsActiveOnly(t *testing.T) {
	cfg := &fairway.Config{
		Proxies: []fairway.Proxy{{ID: "manual", Name: "manual", Host: "1.1.1.1", Port: 80}},
		Lists:   []fairway.List{{Name: "main", Proxies: []string{"manual"}}},
	}
	all := []apiProxy{proxy(2, 10), proxy(1, 5), proxy(3, -1), proxy(4, -10)}
	proxies, lists, r := plan(cfg, all, defaults(), now)

	if got := ids(proxies); !reflect.DeepEqual(got, []string{"manual", "proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("прокси %v", got)
	}
	if got := listOf(lists, "proxy-store"); !reflect.DeepEqual(got, []string{"proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("лист %v", got)
	}
	if got := listOf(lists, "main"); !reflect.DeepEqual(got, []string{"manual"}) {
		t.Fatalf("чужой лист %v", got)
	}
	p := proxies[1]
	want := fairway.Proxy{ID: "proxy-store-1", Name: "Германия-1", Scheme: "http", Host: "10.0.0.1", Port: 8000,
		Login: "u", Password: "p", Country: "DE", Comment: "proxy-store · до 2026-10-05"}
	if p != want {
		t.Fatalf("прокси\n%+v\nwant\n%+v", p, want)
	}
	if len(r.Added) != 2 || len(r.Removed) != 0 {
		t.Fatalf("отчёт %+v", r)
	}
}

func TestPlanSchemeAndNoList(t *testing.T) {
	s := defaults()
	s.List = ""
	a, b := proxy(1, 5), proxy(2, 5)
	b.Type = "socks"
	proxies, lists, _ := plan(&fairway.Config{}, []apiProxy{a, b}, s, now)
	var got []string
	for _, p := range proxies {
		got = append(got, p.Scheme)
	}
	if !reflect.DeepEqual(got, []string{"http", "socks5"}) {
		t.Fatalf("протоколы %v", got)
	}
	if len(lists) != 0 {
		t.Fatalf("листы %v", lists)
	}
}

// Истёкший недавно остаётся где был; давно истёкший и пропавший из
// аккаунта уходят из листов и каталога.
func TestPlanExpiry(t *testing.T) {
	cfg := &fairway.Config{
		Proxies: []fairway.Proxy{
			{ID: "manual", Name: "manual"},
			{ID: "proxy-store-1", Name: "my-name", Comment: "x"},
			{ID: "proxy-store-2", Name: "b"},
			{ID: "proxy-store-4", Name: "d"},
		},
		Lists: []fairway.List{
			{Name: "main", Proxies: []string{"manual", "proxy-store-1", "proxy-store-2", "proxy-store-4"}},
			{Name: "other", Proxies: []string{"proxy-store-2", "manual"}},
		},
	}
	// proxy-store-4 сервис не вернул вовсе.
	proxies, lists, r := plan(cfg, []apiProxy{proxy(1, -2), proxy(2, -4)}, defaults(), now)

	if got := ids(proxies); !reflect.DeepEqual(got, []string{"manual", "proxy-store-1"}) {
		t.Fatalf("прокси %v", got)
	}
	if got := listOf(lists, "main"); !reflect.DeepEqual(got, []string{"manual", "proxy-store-1"}) {
		t.Fatalf("main %v", got)
	}
	if got := listOf(lists, "other"); !reflect.DeepEqual(got, []string{"manual"}) {
		t.Fatalf("other %v", got)
	}
	if proxies[1].Name != "my-name" || proxies[1].Comment != "proxy-store · истёк 2026-09-28" {
		t.Fatalf("истёкший %+v", proxies[1])
	}
	if len(r.Removed) != 2 || len(r.Updated) != 1 {
		t.Fatalf("отчёт %+v", r)
	}
}

// Лист, в котором не осталось бы ни одного прокси, fairway не примет:
// он остаётся как был вместе со своими прокси.
func TestPlanKeepsLastInList(t *testing.T) {
	cfg := &fairway.Config{
		Proxies: []fairway.Proxy{{ID: "proxy-store-1", Name: "a"}, {ID: "proxy-store-2", Name: "b"}},
		Lists: []fairway.List{
			{Name: "only", Proxies: []string{"proxy-store-1"}},
			{Name: "mixed", Proxies: []string{"proxy-store-1", "proxy-store-2"}},
		},
	}
	proxies, lists, r := plan(cfg, []apiProxy{proxy(1, -10), proxy(2, 10)}, defaults(), now)
	if got := ids(proxies); !reflect.DeepEqual(got, []string{"proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("прокси %v", got)
	}
	if got := listOf(lists, "only"); !reflect.DeepEqual(got, []string{"proxy-store-1"}) {
		t.Fatalf("only %v", got)
	}
	if got := listOf(lists, "mixed"); !reflect.DeepEqual(got, []string{"proxy-store-2"}) {
		t.Fatalf("mixed %v", got)
	}
	if len(r.Kept) != 1 || len(r.Warnings) != 1 {
		t.Fatalf("отчёт %+v", r)
	}
}

// Пустой ответ сервиса ничего не удаляет, а прокси без даты окончания
// остаётся как был.
func TestPlanSafety(t *testing.T) {
	cfg := &fairway.Config{
		Proxies: []fairway.Proxy{{ID: "proxy-store-1", Name: "a"}, {ID: "proxy-store-2", Name: "b"}},
		Lists:   []fairway.List{{Name: "l", Proxies: []string{"proxy-store-1", "proxy-store-2"}}},
	}
	proxies, lists, _ := plan(cfg, nil, defaults(), now)
	if !reflect.DeepEqual(proxies, cfg.Proxies) || !reflect.DeepEqual(lists, cfg.Lists) {
		t.Fatalf("пустой ответ поменял конфиг: %v %v", proxies, lists)
	}

	bad := proxy(1, 5)
	bad.UnixtimeEnd = 0
	proxies, _, r := plan(cfg, []apiProxy{bad, proxy(2, 5)}, defaults(), now)
	if got := ids(proxies); !reflect.DeepEqual(got, []string{"proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("прокси %v", got)
	}
	if len(r.Warnings) != 1 {
		t.Fatalf("отчёт %+v", r)
	}
}

func TestPlanNameCollision(t *testing.T) {
	cfg := &fairway.Config{Proxies: []fairway.Proxy{{ID: "x", Name: "Германия-1"}}}
	proxies, _, _ := plan(cfg, []apiProxy{proxy(1, 5)}, defaults(), now)
	if proxies[1].Name != "Германия-1-2" {
		t.Fatalf("имя %q", proxies[1].Name)
	}
}

func TestParseSettings(t *testing.T) {
	s, every, err := parseSettings(json.RawMessage(`{"api_key":" k "}`))
	if err != nil || s.APIKey != "k" || every != 10*time.Minute || s.GraceDays != 3 || s.List != "proxy-store" {
		t.Fatalf("%+v %s %v", s, every, err)
	}
	for _, raw := range []string{`{}`, `{"api_key":"k","interval":"10s"}`, `{"api_key":"a b"}`} {
		if _, _, err := parseSettings(json.RawMessage(raw)); err == nil {
			t.Fatalf("%s: нет ошибки", raw)
		}
	}
}

func TestRedact(t *testing.T) {
	got := redact(`Get "Bearer secret": timeout`, "secret")
	if got != `Get "Bearer ***": timeout` {
		t.Fatalf("%q", got)
	}
}

func TestPlanAdoptsManualProxy(t *testing.T) {
	// Руками добавлен прокси 1 и прокси 2, который плагин уже успел
	// добавить сам — дубль.
	p1, p2 := proxy(1, 5), proxy(2, 5)
	p1.IP, p2.IP = "10.0.0.1", "10.0.0.2"
	own2 := toProxy(p2, stateActive, now.AddDate(0, 0, 5))
	own2.Name = "Германия-2"
	cfg := &fairway.Config{
		Proxies: []fairway.Proxy{
			{ID: "m1", Name: "руками", Host: "10.0.0.1", Port: 8000, Comment: "мой"},
			{ID: "m2", Name: "дубль", Host: "10.0.0.2", Port: 8000},
			own2,
		},
		Lists: []fairway.List{
			{Name: "main", Proxies: []string{"m1", "m2"}},
			{Name: "proxy-store", Proxies: []string{"proxy-store-2"}},
		},
	}
	proxies, lists, r := plan(cfg, []apiProxy{p1, p2}, defaults(), now)

	if got := ids(proxies); !reflect.DeepEqual(got, []string{"proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("прокси %v", got)
	}
	if a := proxies[0]; a.Name != "Германия-1" || a.Comment != "proxy-store · до 2026-10-05" {
		t.Fatalf("забранный %+v", a)
	}
	if got := listOf(lists, "main"); !reflect.DeepEqual(got, []string{"proxy-store-1", "proxy-store-2"}) {
		t.Fatalf("main %v", got)
	}
	if !reflect.DeepEqual(r.Adopted, []string{"m1 → proxy-store-1"}) || !reflect.DeepEqual(r.Merged, []string{"m2 → proxy-store-2"}) ||
		len(r.Added) > 0 || len(r.Updated) > 0 {
		t.Fatalf("отчёт %+v", r)
	}

	cfg = &fairway.Config{Proxies: proxies, Lists: lists}
	if _, _, r = plan(cfg, []apiProxy{p1, p2}, defaults(), now); r.changed() {
		t.Fatalf("повтор %+v", r)
	}
}
