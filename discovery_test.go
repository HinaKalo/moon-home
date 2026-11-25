package main

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestMachineCatalog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "services.json")
	r, err := openRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a := &app{cfg: config{origin: "https://moonl.cloud", machineKey: key}, store: r}
	router := gin.New()
	a.discoveryRoutes(router, func(f gin.HandlerFunc) gin.HandlerFunc { return f })

	expires := time.Now().Add(time.Hour)
	appToken := signToken(key, "app", "example", expires)
	agentToken := signToken(key, "agent", "catalog-test", expires)
	test := func(method, url, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://moonl.cloud"+url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("%s %s received %d instead of %d: %s", method, url, response.Code, want, response.Body.String())
		}
		return response
	}
	body := `{"name":"Example","url":"https://example.moonl.cloud/","mcp_url":"https://example.moonl.cloud/mcp","tags":[" Design ","design"],"capabilities":["prototyping"]}`
	endpoint := "/api/v1/services/example"
	test(http.MethodGet, "/api/v1/services", "", "", 401)
	test(http.MethodPost, "/mcp", appToken, "{}", 403)
	test(http.MethodPut, endpoint, agentToken, body, 403)
	test(http.MethodPut, "/api/v1/services/penpot", appToken, body, 403)
	test(http.MethodPut, "/api/v1/services/penpot", signToken(key, "app", "penpot", expires), body, 409)
	test(http.MethodPut, endpoint, appToken, body+"{}", 400)
	test(http.MethodPut, endpoint, appToken, body, 201)
	test(http.MethodPut, endpoint, appToken, body, 200)
	test(http.MethodGet, endpoint, appToken, "", 200)
	test(http.MethodGet, "/api/v1/services", appToken, "", 403)
	test(http.MethodGet, "/api/v1/services", signToken(key, "agent", "expired", time.Now().Add(-time.Minute)), "", 401)
	list := test(http.MethodGet, "/api/v1/services?tag=design", agentToken, "", 200)
	if !bytes.Contains(list.Body.Bytes(), []byte(`"id":"example"`)) {
		t.Fatal("registered service missing from filtered REST response")
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	test(http.MethodPost, "/mcp", agentToken, init, 200)
	mcpList := test(http.MethodPost, "/mcp", agentToken, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 200)
	if !strings.Contains(mcpList.Body.String(), "list_services") || !strings.Contains(mcpList.Body.String(), "get_service") {
		t.Fatal("MCP tools missing")
	}
	find := test(http.MethodPost, "/mcp", agentToken, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_services","arguments":{"q":"penpot"}}}`, 200)
	if !strings.Contains(find.Body.String(), "pen.moonl.cloud") || strings.Contains(find.Body.String(), `"isError":true`) {
		t.Fatalf("MCP search failed: %s", find.Body.String())
	}
	details := test(http.MethodPost, "/mcp", agentToken, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_service","arguments":{"id":"example"}}}`, 200)
	if !strings.Contains(details.Body.String(), "https://example.moonl.cloud/mcp") || strings.Contains(details.Body.String(), `"isError":true`) {
		t.Fatalf("MCP details failed: %s", details.Body.String())
	}
	reopened, err := openRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := reopened.lookup("example")
	if !ok || len(row.Tags) != 1 || row.Tags[0] != "design" {
		t.Fatal("registration did not persist normalized metadata")
	}
	test(http.MethodDelete, endpoint, appToken, "", 204)
	test(http.MethodGet, endpoint, agentToken, "", 404)
}
