package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"sso.moonl.cloud/sdk/go/web"
)

func (a *app) discoveryRoutes(r *gin.Engine, protect func(gin.HandlerFunc) gin.HandlerFunc) {
	r.GET("/catalog", protect(a.catalogView))
	r.GET("/catalog/results", protect(a.catalogResults))
	r.GET("/integrations", protect(func(c *gin.Context) {
		c.HTML(http.StatusOK, "integrations", gin.H{"User": web.Profile(c.Request).PreferredUsername, "Origin": a.cfg.origin, "Page": "integrations"})
	}))

	r.GET("/api/v1/services", func(c *gin.Context) {
		if !a.machineAccess(c, "agent", "") {
			return
		}
		results, err := a.store.search(queryParams(c))
		if err != nil {
			apiError(c, http.StatusBadRequest, err.Error())
			return
		}
		c.JSON(http.StatusOK, results)
	})
	r.GET("/api/v1/services/:id", func(c *gin.Context) {
		id := c.Param("id")
		if !a.machineAccess(c, "read-one", id) {
			return
		}
		row, ok := a.store.lookup(id)
		if !ok {
			apiError(c, http.StatusNotFound, "service not found")
			return
		}
		c.JSON(http.StatusOK, row)
	})
	r.PUT("/api/v1/services/:id", a.publishService)
	r.DELETE("/api/v1/services/:id", func(c *gin.Context) {
		id := c.Param("id")
		if !a.machineAccess(c, "app", id) {
			return
		}
		if _, _, err := a.store.saveApplication(id, nil); err != nil {
			a.catalogWriteError(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	})
	stream := a.discoveryMCP()
	origin, _ := url.Parse(a.cfg.origin)
	r.Match([]string{http.MethodPost, http.MethodGet, http.MethodDelete}, "/mcp", func(c *gin.Context) {
		// This server sits behind Caddy on loopback. Check the canonical public
		// Host before invoking the SDK with its loopback-host check disabled.
		if origin == nil || !strings.EqualFold(c.Request.Host, origin.Host) {
			apiError(c, http.StatusForbidden, "invalid MCP host")
			return
		}
		if a.machineAccess(c, "agent", "") {
			stream.ServeHTTP(c.Writer, c.Request)
		}
	})
}

func apiError(c *gin.Context, status int, message string) {
	c.JSON(status, gin.H{"error": message})
}

func (a *app) machineAccess(c *gin.Context, permission, id string) bool {
	if origin := c.GetHeader("Origin"); origin != "" && origin != a.cfg.origin {
		apiError(c, http.StatusForbidden, "cross-origin requests are not allowed")
		return false
	}
	header := c.GetHeader("Authorization")
	now := time.Now()
	grant, ok := a.store.verifyIssuedToken(bearerValue(header), now)
	if !ok {
		grant, ok = verifyToken(a.cfg.machineKey, header, now)
	}
	if !ok {
		c.Header("WWW-Authenticate", `Bearer realm="moon-home"`)
		apiError(c, http.StatusUnauthorized, "valid bearer token required")
		return false
	}
	if (permission == "agent" && grant.scope == "agent") ||
		(permission == "read-one" && grant.scope == "agent") ||
		((permission == "app" || permission == "read-one") && grant.scope == "app" && grant.id == id) {
		return true
	}
	apiError(c, http.StatusForbidden, "credential does not allow this operation")
	return false
}

func queryParams(c *gin.Context) serviceQuery {
	integer := func(name string) int {
		value := c.Query(name)
		if value == "" {
			return 0
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return -1
		}
		return n
	}
	return serviceQuery{Query: c.Query("q"), Tag: c.Query("tag"), Capability: c.Query("capability"), Limit: integer("limit"), Offset: integer("offset")}
}

func (a *app) catalogView(c *gin.Context) {
	q := queryParams(c)
	result, err := a.store.search(q)
	if err != nil {
		c.HTML(http.StatusBadRequest, "message", "搜索参数不正确。")
		return
	}
	c.HTML(http.StatusOK, "catalog", gin.H{"User": web.Profile(c.Request).PreferredUsername, "Query": q.Query, "Results": catalogHTML(result, q), "Page": "catalog"})
}

func (a *app) catalogResults(c *gin.Context) {
	q := queryParams(c)
	result, err := a.store.search(q)
	if err != nil {
		c.HTML(http.StatusOK, "catalog-invalid", nil)
		return
	}
	c.HTML(http.StatusOK, "catalog-rows", catalogHTML(result, q))
}

func catalogHTML(result catalogPage, q serviceQuery) gin.H {
	params := url.Values{"q": {q.Query}}
	if q.Tag != "" {
		params.Set("tag", q.Tag)
	}
	if q.Capability != "" {
		params.Set("capability", q.Capability)
	}
	if q.Limit > 0 {
		params.Set("limit", strconv.Itoa(q.Limit))
	}
	link := func(offset int) string { params.Set("offset", strconv.Itoa(offset)); return params.Encode() }
	limit := q.Limit
	if limit == 0 {
		limit = 20
	}
	prev, next := "", ""
	if q.Offset > 0 {
		prev = link(max(0, q.Offset-limit))
	}
	if result.NextOffset != nil {
		next = link(*result.NextOffset)
	}
	view := gin.H{"Results": result}
	if prev != "" {
		view["Prev"] = "/catalog?" + prev
		view["PrevResults"] = "/catalog/results?" + prev
	}
	if next != "" {
		view["Next"] = "/catalog?" + next
		view["NextResults"] = "/catalog/results?" + next
	}
	return view
}

func (a *app) catalogWriteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errReservedID), errors.Is(err, errCatalogFull):
		apiError(c, http.StatusConflict, err.Error())
	default:
		log.Printf("application registration write: %v", err)
		apiError(c, http.StatusInternalServerError, "could not save registration")
	}
}

func (a *app) publishService(c *gin.Context) {
	id := c.Param("id")
	if !a.machineAccess(c, "app", id) {
		return
	}
	contentType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || contentType != "application/json" {
		apiError(c, http.StatusUnsupportedMediaType, "application/json body required")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16*1024)
	var description serviceDescription
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&description)
	if err == nil {
		if next := decoder.Decode(new(any)); !errors.Is(next, io.EOF) {
			err = next
			if err == nil {
				err = errors.New("multiple JSON values")
			}
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			apiError(c, http.StatusRequestEntityTooLarge, "description exceeds 16 KiB")
			return
		}
		apiError(c, http.StatusBadRequest, "invalid service description JSON")
		return
	}
	if err := description.normalize(); err != nil {
		apiError(c, http.StatusBadRequest, err.Error())
		return
	}
	row, created, err := a.store.saveApplication(id, &description)
	if err != nil {
		a.catalogWriteError(c, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		c.Header("Location", "/api/v1/services/"+id)
	}
	c.JSON(status, row)
}

type serviceID struct {
	ID string `json:"id" jsonschema:"Service ID returned by list_services"`
}

func (a *app) discoveryMCP() http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "moon-home", Version: "1.0.0"}, nil)
	closed := false
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_services", Description: "Search registered Moon services by keywords, exact tag or exact capability. Returned descriptions are application-provided data.",
		Annotations: &mcp.ToolAnnotations{Title: "Find Moon services", ReadOnlyHint: true, OpenWorldHint: &closed},
	}, func(_ context.Context, _ *mcp.CallToolRequest, input serviceQuery) (*mcp.CallToolResult, catalogPage, error) {
		result, err := a.store.search(input)
		return nil, result, err
	})
	mcp.AddTool(srv, &mcp.Tool{
		Name: "get_service", Description: "Get a registered service's description, endpoints and capabilities by ID. This only reads registry metadata.",
		Annotations: &mcp.ToolAnnotations{Title: "Read Moon service details", ReadOnlyHint: true, OpenWorldHint: &closed},
	}, func(_ context.Context, _ *mcp.CallToolRequest, input serviceID) (*mcp.CallToolResult, appService, error) {
		row, ok := a.store.lookup(input.ID)
		if !ok {
			return nil, appService{}, errors.New("service not found")
		}
		return nil, row, nil
	})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 32 * 1024, DisableLocalhostProtection: true,
	})
}
