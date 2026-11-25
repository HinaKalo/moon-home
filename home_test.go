package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	moonsso "sso.moonl.cloud/sdk/go"
	"sso.moonl.cloud/sdk/go/web"
)

func TestSocketInventory(t *testing.T) {
	input := "udp UNCONN 0 0 127.0.0.1:14999 0.0.0.0:* users:((\"example\",pid=123,fd=4))\n" +
		"udp UNCONN 0 0 127.0.0.1:14999 0.0.0.0:* users:((\"example\",pid=123,fd=9))\n" +
		"tcp LISTEN 0 32 [::1]:14999 [::]:*\n" +
		"tcp LISTEN 0 32 127.0.0.1%lo:14999 0.0.0.0:*\n"
	rows, err := parseSockets(input)
	if err != nil || len(rows) != 2 || rows[0].Network != "tcp" ||
		!slices.Equal(rows[0].Addresses, []string{"127.0.0.1%lo", "::1"}) ||
		!slices.Equal(rows[1].Processes, []string{"example"}) {
		t.Fatalf("socket parser: %+v, %v", rows, err)
	}
	if _, err := parseSockets("unrecognized row"); err == nil {
		t.Fatal("malformed output must not replace the last successful scan")
	}

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	i := &inventory{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go i.run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := i.get()
		if !s.At.IsZero() && !s.Stale {
			keys := map[string]bool{}
			for _, b := range s.Bindings {
				keys[b.Key()] = true
			}
			if !keys[portKey("tcp", tcp.Addr().(*net.TCPAddr).Port)] || !keys[portKey("udp", udp.LocalAddr().(*net.UDPAddr).Port)] || s.Stats.Uptime == "—" {
				t.Fatalf("live scan missed its TCP/UDP sockets or uptime")
			}
			t.Logf("real host: %d distinct TCP/UDP port entries, IPv4/IPv6 bindings merged", len(keys))
			return
		}
		if s.Stale {
			t.Fatal("local ss scan failed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("first scan did not finish")
}

func TestHomeSSOAndRegistry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}
	sign, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	type authorization struct{ nonce, challenge, sub string }
	var pending sync.Map
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			write(map[string]string{
				"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
				"jwks_uri": base + "/jwks", "revocation_endpoint": base + "/revoke",
			})
		case "/jwks":
			write(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
		case "/token":
			id, secret, ok := r.BasicAuth()
			exchange, present := pending.LoadAndDelete(r.FormValue("code"))
			if !ok || id != "test-home" || secret != "test-only" || !present {
				http.Error(w, "invalid test client or code", http.StatusBadRequest)
				return
			}
			request := exchange.(authorization)
			digest := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != request.challenge {
				http.Error(w, "invalid PKCE verifier", http.StatusBadRequest)
				return
			}
			claims, _ := json.Marshal(map[string]any{
				"iss": base, "aud": id, "sub": request.sub, "nonce": request.nonce,
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "fixture",
			})
			obj, _ := sign.Sign(claims)
			token, _ := obj.CompactSerialize()
			write(map[string]any{"id_token": token, "access_token": "test-access", "token_type": "Bearer", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	gin.SetMode(gin.TestMode)
	registryPath := filepath.Join(t.TempDir(), "services.json")
	store, err := openRegistry(registryPath)
	if err != nil {
		t.Fatal(err)
	}
	home := httptest.NewUnstartedServer(nil)
	origin := "http://" + home.Listener.Addr().String()
	provider, err := moonsso.NewClient(moonsso.Config{
		Issuer: issuer.URL, ClientID: "test-home", ClientSecret: "test-only", RedirectURL: origin + "/auth/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := web.New(web.Options{Client: provider, CookieName: homeCookie})
	if err != nil {
		t.Fatal(err)
	}
	a := &app{
		cfg: config{origin: origin, issuer: issuer.URL, registryAdmins: map[string]bool{"allowed": true}},
		scan: &inventory{current: snapshot{
			At: time.Now(), Stats: readStats(), Bindings: []binding{{Network: "tcp", Port: 12345, Addresses: []string{"127.0.0.1"}}},
		}},
		store: store,
	}
	home.Config.Handler = a.router(auth)
	home.Start()
	defer home.Close()

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request := func(method, path, requestOrigin string, fields url.Values, htmx bool) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(method, origin+path, strings.NewReader(fields.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", requestOrigin)
		}
		if htmx {
			req.Header.Set("HX-Request", "true")
		}
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header, string(body)
	}
	login := func(sub string) {
		t.Helper()
		status, header, _ := request("GET", "/auth/login", "", nil, false)
		destination, err := url.Parse(header.Get("Location"))
		if status != 302 || err != nil || destination.Host != strings.TrimPrefix(issuer.URL, "http://") {
			t.Fatal("anonymous access did not start Moon SSO")
		}
		q := destination.Query()
		pending.Store(sub, authorization{q.Get("nonce"), q.Get("code_challenge"), sub})
		cb := url.Values{"state": {q.Get("state")}, "iss": {issuer.URL}, "code": {sub}}
		if status, _, body := request("GET", "/auth/callback?"+cb.Encode(), "", nil, false); status != 302 {
			t.Fatalf("callback: %d %s", status, body)
		}
	}

	if status, h, body := request("GET", "/ports", "", nil, true); status != 200 || h.Get("HX-Redirect") == "" || strings.Contains(body, "12345") {
		t.Fatal("anonymous HTMX request exposed the port list or failed to redirect")
	}
	if status, _, _ := request("GET", "/tokens", "", nil, false); status != 302 {
		t.Fatal("anonymous visitor could enter token management")
	}
	login("viewer")
	if status, _, body := request("GET", "/", "", nil, false); status != 200 ||
		!strings.Contains(body, "12345") || strings.Contains(body, `id="register"`) {
		t.Fatal("ordinary Moon account must have read-only access")
	}
	if status, _, _ := request("POST", "/registry", origin, nil, false); status != 403 {
		t.Fatal("ordinary Moon account can change the registry")
	}
	tokenForm := url.Values{"name": {"Viewer credential"}, "scope": {"agent"}, "days": {"7"}}
	if status, _, _ := request("POST", "/tokens", "https://other.moonl.cloud", tokenForm, true); status != 403 {
		t.Fatal("cross-origin token creation allowed")
	}
	if status, headers, body := request("POST", "/tokens", origin, tokenForm, true); status != 200 ||
		!strings.Contains(body, "mhw1.") || headers.Get("Cache-Control") != "no-store" {
		t.Fatal("ordinary account could not issue and safely reveal a token")
	}
	if status, _, body := request("GET", "/tokens", "", nil, false); status != 200 ||
		!strings.Contains(body, "Viewer credential") || strings.Contains(body, "mhw1.") {
		t.Fatal("token list missing or redisplayed the bearer secret")
	}
	viewerTokenID := store.ownerTokens("viewer")[0].ID
	if status, _, _ := request("POST", "/auth/logout", origin, nil, false); status != 302 {
		t.Fatalf("logout returned %d", status)
	}
	if status, _, body := request("GET", "/", "", nil, false); status != 200 || !strings.Contains(body, "通过 Moon SSO 登录") || strings.Contains(body, "12345") {
		t.Fatal("logged-out visitor should see only the sign-in screen")
	}
	login("allowed")
	if status, _, body := request("GET", "/", "", nil, false); status != 200 || !strings.Contains(body, "Moon 控制台") {
		t.Fatal("approved account could not load the dashboard")
	}
	if status, _, body := request("GET", "/tokens", "", nil, false); status != 200 || strings.Contains(body, "Viewer credential") {
		t.Fatal("another account can see the token")
	}
	if status, _, _ := request("POST", "/tokens/"+viewerTokenID+"/revoke", origin, nil, true); status != 404 {
		t.Fatal("another account can revoke the token")
	}
	fields := url.Values{"name": {"Smoke service"}, "url": {"https://test.moonl.cloud/"}, "network": {"tcp"}, "port": {"12345"}}
	if status, _, _ := request("POST", "/registry", "https://other.moonl.cloud", fields, false); status != 403 {
		t.Fatal("cross-origin registry write allowed")
	}
	if status, _, body := request("POST", "/registry", origin, fields, false); status != 303 {
		t.Fatalf("registry save: %d %s", status, body)
	}
	reopened, err := openRegistry(registryPath)
	if err != nil || len(reopened.custom) != 1 || reopened.custom[0].Name != "Smoke service" {
		t.Fatalf("registry did not survive reopening: %v", err)
	}
	if status, _, body := request("GET", "/ports?q=Smoke+service", "", nil, true); status != 200 ||
		!strings.Contains(body, "test.moonl.cloud") || !strings.Contains(body, "12345") || strings.Contains(body, "<html") {
		t.Fatal("HTMX filter did not return the registered link and port fragment")
	}
}
