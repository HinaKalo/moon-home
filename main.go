package main

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	moonsso "sso.moonl.cloud/sdk/go"
	"sso.moonl.cloud/sdk/go/web"
)

//go:embed ui/* services.json
var assets embed.FS

const homeCookie = "moon_home_session"

type config struct {
	address, origin, issuer, clientID, clientSecret, registryPath string
	subjects, registryAdmins                                      map[string]bool
	machineKey                                                    []byte
}

func envDefault(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func subjectSet(raw string) map[string]bool {
	result := map[string]bool{}
	for _, s := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		result[s] = true
	}
	return result
}

func loadConfig() (config, error) {
	cfg := config{
		address:  envDefault("MOON_HOME_LISTEN", "127.0.0.1:19180"),
		origin:   envDefault("MOON_HOME_URL", "https://moonl.cloud"),
		issuer:   envDefault("MOON_SSO_ISSUER", "https://sso.moonl.cloud"),
		clientID: os.Getenv("MOON_SSO_CLIENT_ID"), clientSecret: os.Getenv("MOON_SSO_CLIENT_SECRET"),
		registryPath:   envDefault("MOON_HOME_REGISTRY", "/var/lib/moon-home/services.json"),
		subjects:       subjectSet(os.Getenv("MOON_HOME_ALLOWED_SUBJECTS")),
		registryAdmins: subjectSet(os.Getenv("MOON_HOME_REGISTRY_ADMINS")),
	}
	host, _, err := net.SplitHostPort(cfg.address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return cfg, errors.New("MOON_HOME_LISTEN must bind a loopback IP")
	}
	cfg.origin = strings.TrimSuffix(cfg.origin, "/")
	for _, raw := range []string{cfg.origin, cfg.issuer} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return cfg, errors.New("moon-home and SSO URLs must be origins")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
			return cfg, errors.New("moon-home and SSO URLs require HTTPS, except on a loopback IP")
		}
	}
	if cfg.clientID == "" || cfg.clientSecret == "" {
		return cfg, errors.New("configure MOON_SSO_CLIENT_ID and MOON_SSO_CLIENT_SECRET")
	}
	cfg.machineKey, err = machineKey()
	return cfg, err
}

type app struct {
	cfg   config
	scan  *inventory
	store *registry
}

func (a *app) router(auth *web.Manager) *gin.Engine {
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Referrer-Policy", "same-origin")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		c.Next()
	})
	r.SetHTMLTemplate(template.Must(template.New("moon").Funcs(template.FuncMap{
		"join": strings.Join,
	}).ParseFS(assets, "ui/*.html")))
	for name, mime := range map[string]string{"home.css": "text/css; charset=utf-8", "htmx.min.js": "text/javascript; charset=utf-8", "HTMX-LICENSE.txt": "text/plain; charset=utf-8", "tokens.js": "text/javascript; charset=utf-8"} {
		data, err := assets.ReadFile("ui/" + name)
		if err != nil {
			panic(err)
		}
		r.GET("/assets/"+name, func(c *gin.Context) { c.Data(http.StatusOK, mime, data) })
	}
	routes := auth.Routes()
	r.GET("/auth/login", gin.WrapH(routes))
	r.GET("/auth/callback", gin.WrapH(routes))
	r.POST("/auth/backchannel-logout", gin.WrapH(routes))
	r.POST("/auth/logout", a.sameOrigin, gin.WrapH(routes))
	protect := func(handler gin.HandlerFunc) gin.HandlerFunc {
		return func(c *gin.Context) {
			auth.Require(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				c.Request = req
				p := web.Profile(req)
				if p == nil || p.Sub == "" || (len(a.cfg.subjects) > 0 && !a.cfg.subjects[p.Sub]) {
					c.HTML(http.StatusForbidden, "denied", a.cfg.issuer)
					return
				}
				handler(c)
			})).ServeHTTP(c.Writer, c.Request)
		}
	}
	homepage := protect(a.home)
	cookie := homeCookie
	if strings.HasPrefix(a.cfg.origin, "https:") {
		cookie = "__Host-" + cookie
	}
	r.GET("/", func(c *gin.Context) {
		if _, err := c.Request.Cookie(cookie); err != nil {
			c.HTML(http.StatusOK, "login", nil)
			return
		}
		homepage(c)
	})
	r.GET("/overview", protect(a.overview))
	r.GET("/ports", protect(a.ports))
	r.POST("/registry", a.sameOrigin, protect(a.updateRegistry))
	r.GET("/tokens", protect(func(c *gin.Context) { a.showTokens(c, tokenPageView{}, http.StatusOK) }))
	r.POST("/tokens", a.sameOrigin, protect(a.createUserToken))
	r.POST("/tokens/:id/:action", a.sameOrigin, protect(a.changeUserToken))
	a.discoveryRoutes(r, protect)
	return r
}

func (a *app) sameOrigin(c *gin.Context) {
	if c.GetHeader("Origin") != a.cfg.origin {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Next()
}

type panel struct {
	snapshot
	Services  []serviceRow
	HostTime  string
	Active    int
	CanManage bool
}

func (a *app) canManage(c *gin.Context) bool {
	p := web.Profile(c.Request)
	return p != nil && a.cfg.registryAdmins[p.Sub]
}

func (a *app) panel(c *gin.Context) panel {
	s := a.scan.get()
	p := panel{snapshot: s, Services: a.store.rows(s), CanManage: a.canManage(c)}
	for _, entry := range p.Services {
		if entry.Tone == "good" {
			p.Active++
		}
	}
	if !s.At.IsZero() {
		p.HostTime = s.At.In(time.FixedZone("KST", 9*3600)).Format("01-02 15:04:05 KST")
	}
	return p
}

type portRow struct {
	binding
	Services []serviceRow
}

func (a *app) matchingPorts(query string) []portRow {
	s := a.scan.get()
	links := map[string][]serviceRow{}
	for _, row := range a.store.rows(s) {
		links[row.Key()] = append(links[row.Key()], row)
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var result []portRow
	for _, b := range s.Bindings {
		labels := strings.Join(b.Processes, " ") + " " + b.Key() + " " + strings.Join(b.Addresses, " ")
		for _, service := range links[b.Key()] {
			labels += " " + service.Name + " " + service.URL
		}
		if strings.Contains(strings.ToLower(labels), q) {
			result = append(result, portRow{binding: b, Services: links[b.Key()]})
		}
	}
	return result
}

func (a *app) home(c *gin.Context) {
	p := web.Profile(c.Request)
	c.HTML(http.StatusOK, "home", gin.H{
		"Panel": a.panel(c), "Ports": a.matchingPorts(""), "User": p.PreferredUsername,
		"Saved": c.Query("saved") == "1", "Page": "home",
	})
}

func (a *app) overview(c *gin.Context) { c.HTML(http.StatusOK, "overview", a.panel(c)) }

func (a *app) ports(c *gin.Context) { c.HTML(http.StatusOK, "ports", a.matchingPorts(c.Query("q"))) }

func (a *app) updateRegistry(c *gin.Context) {
	if !a.canManage(c) {
		c.HTML(http.StatusForbidden, "message", "当前 Moon 账号没有登记服务入口的权限。")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	if err := c.Request.ParseForm(); err != nil {
		c.HTML(http.StatusBadRequest, "message", "无法读取登记内容。")
		return
	}
	form := c.Request.PostForm
	port, _ := strconv.Atoi(form.Get("port"))
	entry := service{
		Name: strings.TrimSpace(form.Get("name")), URL: strings.TrimSpace(form.Get("url")),
		Network: form.Get("network"), Port: port,
	}
	remove := form.Get("action") == "remove"
	if !remove {
		if err := entry.validate(); err != nil {
			c.HTML(http.StatusBadRequest, "message", err.Error())
			return
		}
		// Registry links can only reference a port discovered on this host.
		s := a.scan.get()
		found := false
		if !s.Stale {
			for _, b := range s.Bindings {
				if b.Key() == entry.Key() {
					found = true
					break
				}
			}
		}
		if !found {
			c.HTML(http.StatusConflict, "message", "当前扫描未发现这个端口，请确认服务正在监听。")
			return
		}
	}
	if err := a.store.save(entry, remove); err != nil {
		log.Printf("save registry: %v", err)
		c.HTML(http.StatusInternalServerError, "message", "写入登记失败。")
		return
	}
	c.Redirect(http.StatusSeeOther, "/?saved=1")
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "issue-token" {
		if err := issueToken(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	store, err := openRegistry(cfg.registryPath)
	if err != nil {
		return err
	}
	client, err := moonsso.NewClient(moonsso.Config{
		Issuer: cfg.issuer, ClientID: cfg.clientID, ClientSecret: cfg.clientSecret,
		RedirectURL: cfg.origin + "/auth/callback",
	})
	if err != nil {
		return err
	}
	auth, err := web.New(web.Options{
		Client: client, CookieName: homeCookie, CookieSecure: strings.HasPrefix(cfg.origin, "https:"),
		SessionTTL: 8 * time.Hour,
	})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	gin.SetMode(gin.ReleaseMode)
	a := &app{cfg: cfg, scan: &inventory{}, store: store}
	go a.scan.run(ctx)
	srv := &http.Server{
		Addr: cfg.address, Handler: a.router(auth), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 * 1024,
	}
	go func() {
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("Moon Home listening on %s", cfg.address)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
