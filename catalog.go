package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxApplications = 512

var (
	slug           = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
	errReservedID  = errors.New("service ID is reserved")
	errCatalogFull = errors.New("application catalog limit reached")
)

type serviceDescription struct {
	Name         string   `json:"name"`
	URL          string   `json:"url"`
	Description  string   `json:"description,omitempty"`
	DocsURL      string   `json:"docs_url,omitempty"`
	APIURL       string   `json:"api_url,omitempty"`
	MCPURL       string   `json:"mcp_url,omitempty"`
	Version      string   `json:"version,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type appService struct {
	ID string `json:"id"`
	serviceDescription
	Source    string     `json:"source"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

func (d *serviceDescription) normalize() error {
	d.Name = strings.TrimSpace(d.Name)
	d.URL = strings.TrimSpace(d.URL)
	d.Description = strings.TrimSpace(d.Description)
	d.DocsURL = strings.TrimSpace(d.DocsURL)
	d.APIURL = strings.TrimSpace(d.APIURL)
	d.MCPURL = strings.TrimSpace(d.MCPURL)
	d.Version = strings.TrimSpace(d.Version)
	if d.Name == "" || utf8.RuneCountInString(d.Name) > 72 || strings.IndexFunc(d.Name, unicode.IsControl) >= 0 {
		return errors.New("name must contain 1–72 printable characters")
	}
	if !validHTTPS(d.URL) {
		return errors.New("url must be an HTTPS URL without embedded credentials")
	}
	for _, endpoint := range []string{d.DocsURL, d.APIURL, d.MCPURL} {
		if endpoint != "" && !validHTTPS(endpoint) {
			return errors.New("docs_url, api_url and mcp_url must be HTTPS URLs without embedded credentials")
		}
	}
	if utf8.RuneCountInString(d.Description) > 640 || utf8.RuneCountInString(d.Version) > 64 {
		return errors.New("description and version are limited to 640 and 64 characters respectively")
	}
	for _, values := range []*[]string{&d.Tags, &d.Capabilities} {
		if len(*values) > 16 {
			return errors.New("at most 16 tags and 16 capabilities")
		}
		for i, value := range *values {
			value = strings.ToLower(strings.TrimSpace(value))
			if !slug.MatchString(value) {
				return errors.New("tags and capabilities must be lowercase identifiers (e.g. design or gpu-render)")
			}
			(*values)[i] = value
		}
		slices.Sort(*values)
		*values = slices.Compact(*values)
	}
	return nil
}

func (r *registry) loadApplications() error {
	path := r.path + ".apps.json"
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &r.apps); err != nil {
		return fmt.Errorf("read application registry: %w", err)
	}
	if len(r.apps) > maxApplications {
		return errCatalogFull
	}
	for id, row := range r.apps {
		if !slug.MatchString(id) || r.reservedID(id) || row.ID != id || row.Source != "application" {
			return fmt.Errorf("invalid persisted application ID %q", id)
		}
		if err := row.serviceDescription.normalize(); err != nil {
			return fmt.Errorf("invalid persisted application %q: %w", id, err)
		}
		r.apps[id] = row
	}
	return nil
}

func (r *registry) reservedID(id string) bool {
	return strings.HasPrefix(id, "entry-") || slices.ContainsFunc(r.seed, func(s service) bool { return s.ID == id })
}

func (r *registry) saveApplication(id string, description *serviceDescription) (appService, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reservedID(id) {
		return appService{}, false, errReservedID
	}
	_, exists := r.apps[id]
	if description == nil && !exists {
		return appService{}, false, nil
	}
	if description != nil && !exists && len(r.apps) >= maxApplications {
		return appService{}, false, errCatalogFull
	}
	next := maps.Clone(r.apps)
	if next == nil {
		next = map[string]appService{}
	}
	row := appService{}
	if description == nil {
		delete(next, id)
	} else {
		now := time.Now().UTC()
		row = appService{ID: id, serviceDescription: *description, Source: "application", UpdatedAt: &now}
		next[id] = row
	}
	if err := writeRegistry(r.path+".apps.json", next); err != nil {
		return appService{}, false, err
	}
	r.apps = next
	return row, !exists, nil
}

func (r *registry) catalog() []appService {
	r.mu.RLock()
	defer r.mu.RUnlock()
	byURL := map[string]appService{}
	for _, s := range r.seed {
		byURL[s.URL] = appService{ID: s.ID, serviceDescription: serviceDescription{
			Name: s.Name, URL: s.URL, Description: s.Description, Tags: s.Tags, Capabilities: s.Capabilities,
		}, Source: "built-in"}
	}
	for _, s := range r.custom {
		row := byURL[s.URL]
		if row.ID == "" {
			hash := sha256.Sum256([]byte(s.URL))
			row.ID = fmt.Sprintf("entry-%x", hash[:16])
		}
		row.Name, row.URL, row.Source = s.Name, s.URL, "manual"
		byURL[s.URL] = row
	}
	result := make([]appService, 0, len(byURL)+len(r.apps))
	for _, row := range byURL {
		result = append(result, row)
	}
	for _, row := range r.apps {
		result = append(result, row)
	}
	slices.SortFunc(result, func(a, b appService) int {
		if byName := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); byName != 0 {
			return byName
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return result
}

type serviceQuery struct {
	Query      string `json:"q,omitempty" jsonschema:"Keywords to match by name, description, tags or capability"`
	Tag        string `json:"tag,omitempty" jsonschema:"Exact tag identifier"`
	Capability string `json:"capability,omitempty" jsonschema:"Exact capability identifier"`
	Limit      int    `json:"limit,omitempty" jsonschema:"Batch size from 1 to 50; defaults to 20"`
	Offset     int    `json:"offset,omitempty" jsonschema:"Offset returned by a previous call"`
}

type catalogPage struct {
	Services   []appService `json:"services"`
	Total      int          `json:"total"`
	NextOffset *int         `json:"next_offset,omitempty"`
}

func (r *registry) search(q serviceQuery) (catalogPage, error) {
	result := catalogPage{Services: []appService{}}
	if len(q.Query) > 512 || len(q.Tag) > 64 || len(q.Capability) > 64 || q.Limit < 0 || q.Limit > 50 || q.Offset < 0 {
		return result, errors.New("invalid search arguments")
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	words := strings.Fields(strings.ToLower(q.Query))
	tag, capability := strings.ToLower(q.Tag), strings.ToLower(q.Capability)
	for _, row := range r.catalog() {
		if tag != "" && !slices.Contains(row.Tags, tag) || capability != "" && !slices.Contains(row.Capabilities, capability) {
			continue
		}
		haystack := strings.ToLower(strings.Join([]string{row.ID, row.Name, row.Description, row.URL, strings.Join(row.Tags, " "), strings.Join(row.Capabilities, " ")}, " "))
		if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(haystack, w) }) {
			continue
		}
		if result.Total >= q.Offset && len(result.Services) < q.Limit {
			result.Services = append(result.Services, row)
		}
		result.Total++
	}
	if len(result.Services) > 0 && q.Offset+len(result.Services) < result.Total {
		next := q.Offset + len(result.Services)
		result.NextOffset = &next
	}
	return result, nil
}

func (r *registry) lookup(id string) (appService, bool) {
	rows := r.catalog()
	i := slices.IndexFunc(rows, func(row appService) bool { return row.ID == id })
	if i < 0 {
		return appService{}, false
	}
	return rows[i], true
}
