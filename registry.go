package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

type service struct {
	Name         string   `json:"name"`
	URL          string   `json:"url"`
	Network      string   `json:"network"`
	Port         int      `json:"port"`
	ID           string   `json:"id,omitempty"`
	Description  string   `json:"description,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

func (s service) Key() string { return portKey(s.Network, s.Port) }

func validHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(raw) <= 2048
}

func (s service) validate() error {
	if !validHTTPS(s.URL) {
		return errors.New("入口需要填写完整的 HTTPS 地址")
	}
	if s.Network != "tcp" && s.Network != "udp" || s.Port < 1 || s.Port > 65535 {
		return errors.New("请选择有效协议并填写 1–65535 的端口")
	}
	if s.Name == "" || utf8.RuneCountInString(s.Name) > 72 {
		return errors.New("服务名称需要填写 1–72 个字符")
	}
	return nil
}

type registry struct {
	mu     sync.RWMutex
	path   string
	seed   []service
	custom []service
	apps   map[string]appService
	tokens map[string]issuedToken
}

func openRegistry(path string) (*registry, error) {
	r := &registry{path: path, apps: map[string]appService{}}
	src, err := assets.ReadFile("services.json")
	if err != nil {
		return nil, err
	}
	if r.seed, err = decodeServices(src); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err == nil {
		r.custom, err = decodeServices(b)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := r.loadApplications(); err != nil {
		return nil, err
	}
	if err := r.loadTokens(); err != nil {
		return nil, err
	}
	return r, nil
}

func decodeServices(data []byte) ([]service, error) {
	var entries []service
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	for _, row := range entries {
		if err := row.validate(); err != nil {
			return nil, fmt.Errorf("invalid service %q: %w", row.Name, err)
		}
	}
	return entries, nil
}

type serviceRow struct {
	service
	Status string
	Tone   string
	Custom bool
}

func (r *registry) rows(s snapshot) []serviceRow {
	r.mu.RLock()
	defer r.mu.RUnlock()
	listening := make(map[string]bool, len(s.Bindings))
	for _, b := range s.Bindings {
		listening[b.Key()] = true
	}
	rows := make([]serviceRow, 0, len(r.seed)+len(r.custom))
	overridden := map[string]bool{}
	for _, row := range r.custom {
		rows = append(rows, serviceRow{service: row, Custom: true})
		overridden[row.URL] = true
	}
	for _, row := range r.seed {
		if !overridden[row.URL] {
			rows = append(rows, serviceRow{service: row})
		}
	}
	for j := range rows {
		row := &rows[j]
		switch {
		case s.Stale || s.At.IsZero():
			row.Status, row.Tone = "未知", "muted"
		case listening[row.Key()]:
			row.Status, row.Tone = "端口监听中", "good"
		default:
			row.Status, row.Tone = "未监听", "warn"
		}
	}
	slices.SortStableFunc(rows, func(a, b serviceRow) int {
		if a.Tone == "good" && b.Tone != "good" {
			return -1
		}
		if a.Tone != "good" && b.Tone == "good" {
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return rows
}

func (r *registry) save(row service, remove bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(r.custom), func(s service) bool { return s.URL == row.URL })
	if remove && len(next) == len(r.custom) {
		return nil
	}
	if !remove {
		next = append(next, row)
	}
	if err := writeRegistry(r.path, next); err != nil {
		return err
	}
	r.custom = next
	return nil
}

func writeRegistry(path string, rows any) error {
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".services-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(b)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), path)
}
