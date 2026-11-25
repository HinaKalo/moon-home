package main

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	errTokenNotFound = errors.New("token not found")
	errTokenLimit    = errors.New("token count limit reached")
	errTokenInUse    = errors.New("token is active or attached to a service")
)

type issuedToken struct {
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	Name      string    `json:"name"`
	Scope     string    `json:"scope"`
	ServiceID string    `json:"service_id,omitempty"`
	Days      int       `json:"days"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Digest    []byte    `json:"digest,omitempty"`
}

func (t issuedToken) grantID() string {
	if t.Scope == "app" {
		return t.ServiceID
	}
	return t.ID
}

func (t issuedToken) active(now time.Time) bool {
	return len(t.Digest) == sha256.Size && now.Before(t.ExpiresAt)
}

func validTokenDays(days int) bool {
	return days == 7 || days == 30 || days == 90
}

func validTokenName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 64 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (r *registry) loadTokens() error {
	b, err := os.ReadFile(r.path + ".tokens.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &r.tokens); err != nil {
		return fmt.Errorf("read token registry: %w", err)
	}
	for id, t := range r.tokens {
		if id != t.ID || !slug.MatchString(id) || t.Owner == "" || !validGrant(t.Scope, t.grantID()) ||
			!validTokenDays(t.Days) || !validTokenName(t.Name) || t.IssuedAt.IsZero() || !t.ExpiresAt.After(t.IssuedAt) ||
			(len(t.Digest) != 0 && len(t.Digest) != sha256.Size) || (t.Scope == "app" && t.ServiceID != "app-"+id) ||
			(t.Scope == "agent" && t.ServiceID != "") {
			return fmt.Errorf("invalid token registry record %q", id)
		}
	}
	return nil
}

func (r *registry) ownerTokens(owner string) []issuedToken {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var tokens []issuedToken
	for _, t := range r.tokens {
		if t.Owner == owner {
			tokens = append(tokens, t)
		}
	}
	slices.SortFunc(tokens, func(a, b issuedToken) int {
		if v := b.IssuedAt.Compare(a.IssuedAt); v != 0 {
			return v
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return tokens
}

func (r *registry) hasApplication(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, exists := r.apps[id]
	return exists
}

func newTokenSecret(t *issuedToken, now time.Time) string {
	random := make([]byte, 32)
	rand.Read(random)
	raw := "mhw1." + t.ID + "." + base64.RawURLEncoding.EncodeToString(random)
	sum := sha256.Sum256([]byte(raw))
	t.Digest = sum[:]
	t.IssuedAt = now
	t.ExpiresAt = now.Add(time.Duration(t.Days) * 24 * time.Hour)
	return raw
}

func (r *registry) saveToken(id string, t *issuedToken) error {
	next := maps.Clone(r.tokens)
	if next == nil {
		next = map[string]issuedToken{}
	}
	if t == nil {
		delete(next, id)
	} else {
		next[id] = *t
	}
	if err := writeRegistry(r.path+".tokens.json", next); err != nil {
		return err
	}
	r.tokens = next
	return nil
}

func (r *registry) createToken(owner, name, scope string, days int, now time.Time) (issuedToken, string, error) {
	if owner == "" || !validTokenName(name) || (scope != "app" && scope != "agent") || !validTokenDays(days) {
		return issuedToken{}, "", errors.New("invalid token request")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, current := range r.tokens {
		if current.Owner == owner {
			count++
		}
	}
	if count >= 50 || len(r.tokens) >= 8192 {
		return issuedToken{}, "", errTokenLimit
	}
	var id string
	for {
		id = strings.ToLower(rand.Text())
		_, tokenExists := r.tokens[id]
		_, appExists := r.apps["app-"+id]
		if !tokenExists && !appExists {
			break
		}
	}
	t := issuedToken{ID: id, Owner: owner, Name: name, Scope: scope, Days: days}
	if scope == "app" {
		t.ServiceID = "app-" + id
	}
	raw := newTokenSecret(&t, now)
	if err := r.saveToken(id, &t); err != nil {
		return issuedToken{}, "", err
	}
	return t, raw, nil
}

func (r *registry) changeToken(owner, id, action string, now time.Time) (issuedToken, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tokens[id]
	if !ok || t.Owner != owner {
		return issuedToken{}, "", errTokenNotFound
	}
	switch action {
	case "rotate":
		raw := newTokenSecret(&t, now)
		if err := r.saveToken(id, &t); err != nil {
			return issuedToken{}, "", err
		}
		return t, raw, nil
	case "revoke":
		if len(t.Digest) == 0 {
			return t, "", nil
		}
		t.Digest = nil
		return t, "", r.saveToken(id, &t)
	case "remove":
		if _, registered := r.apps[t.ServiceID]; t.active(now) || registered {
			return issuedToken{}, "", errTokenInUse
		}
		return t, "", r.saveToken(id, nil)
	default:
		return issuedToken{}, "", errTokenNotFound
	}
}

func (r *registry) verifyIssuedToken(raw string, now time.Time) (tokenGrant, bool) {
	prefix, rest, ok := strings.Cut(raw, ".")
	id, secret, hasSecret := strings.Cut(rest, ".")
	if !ok || !hasSecret || prefix != "mhw1" || !slug.MatchString(id) || len(secret) != 43 {
		return tokenGrant{}, false
	}
	sum := sha256.Sum256([]byte(raw))
	r.mu.RLock()
	t, exists := r.tokens[id]
	r.mu.RUnlock()
	if !exists || !t.active(now) || !hmac.Equal(sum[:], t.Digest) {
		return tokenGrant{}, false
	}
	return tokenGrant{scope: t.Scope, id: t.grantID()}, true
}
