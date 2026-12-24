package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// settings — настройки плагина (settings_schema в manifest.json).
type settings struct {
	APIKey string `json:"api_key"`
	// List — лист, в который попадают новые прокси. Пусто — только в
	// каталог прокси.
	List string `json:"list"`
	// Interval — как часто синхронизироваться.
	Interval string `json:"interval"`
	// GraceDays — сколько дней после окончания прокси не трогать.
	GraceDays int `json:"grace_days"`
	// ViaFairway — ходить в API через прокси самого fairway.
	ViaFairway bool `json:"via_fairway"`
	// DirectFallback — если через fairway не вышло (ошибка сети),
	// повторить напрямую.
	DirectFallback bool `json:"direct_fallback"`
}

const minInterval = time.Minute

func parseSettings(raw json.RawMessage) (settings, time.Duration, error) {
	s := settings{List: "proxy-store", Interval: "10m", GraceDays: 3}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return s, 0, err
		}
	}
	s.APIKey = strings.TrimSpace(s.APIKey)
	s.List = strings.TrimSpace(s.List)
	if s.APIKey == "" {
		return s, 0, fmt.Errorf("api_key is not set")
	}
	if strings.ContainsAny(s.APIKey, "\r\n\t ") {
		return s, 0, fmt.Errorf("api_key contains invalid characters")
	}
	if s.GraceDays < 0 {
		return s, 0, fmt.Errorf("grace_days must not be negative")
	}
	every, err := time.ParseDuration(s.Interval)
	if err != nil {
		return s, 0, fmt.Errorf("interval: %w", err)
	}
	if every < minInterval {
		return s, 0, fmt.Errorf("interval %s is shorter than %s", every, minInterval)
	}
	return s, every, nil
}

// num — число, которое API отдаёт то строкой ("11"), то числом.
type num int64

func (n *num) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid number")
	}
	*n = num(v)
	return nil
}

// money — сумма, которую API отдаёт то строкой ("48.80"), то числом.
type money float64

func (m *money) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*m = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid number")
	}
	*m = money(v)
	return nil
}

// apiProxy — прокси в ответе getproxy для серверных прокси.
type apiProxy struct {
	ID   num    `json:"id"`
	IP   string `json:"ip"`
	Port num    `json:"port"`
	User string `json:"user"`
	Pass string `json:"pass"`
	// Type — http или socks.
	Type    string `json:"type"`
	Country string `json:"country"`
	// DateEnd — строка без часового пояса; верим UnixtimeEnd.
	DateEnd     string `json:"date_end"`
	UnixtimeEnd num    `json:"unixtime_end"`
	Comment     string `json:"comment"`
	Active      num    `json:"active"`
}

func (p apiProxy) end() (time.Time, error) {
	if p.UnixtimeEnd <= 0 {
		return time.Time{}, fmt.Errorf("proxy %d: no unixtime_end", p.ID)
	}
	return time.Unix(int64(p.UnixtimeEnd), 0).UTC(), nil
}

func redact(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "***")
}
