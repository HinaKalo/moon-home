package main

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"sso.moonl.cloud/sdk/go/web"
)

type tokenRow struct {
	ID, Name, ScopeLabel, ServiceID, Expires, Status string
	Active, CanRemove                                bool
}

type tokenPageView struct {
	User, Page, Origin                        string
	Rows                                      []tokenRow
	FreshToken, FreshServiceID, Notice, Error string
}

func (a *app) showTokens(c *gin.Context, result tokenPageView, status int) {
	p := web.Profile(c.Request)
	result.User, result.Page, result.Origin = p.PreferredUsername, "tokens", a.cfg.origin
	now := time.Now()
	for _, t := range a.store.ownerTokens(p.Sub) {
		row := tokenRow{
			ID: t.ID, Name: t.Name, ServiceID: t.ServiceID, ScopeLabel: "Agent 只读",
			Expires: t.ExpiresAt.In(time.FixedZone("KST", 9*3600)).Format("2006-01-02 15:04 KST"),
			Active:  t.active(now),
		}
		if t.Scope == "app" {
			row.ScopeLabel = "应用自注册"
		}
		switch {
		case row.Active:
			row.Status = "有效"
		case len(t.Digest) == 0:
			row.Status = "已撤销"
		default:
			row.Status = "已过期"
		}
		row.CanRemove = !row.Active && !a.store.hasApplication(t.ServiceID)
		result.Rows = append(result.Rows, row)
	}
	if c.GetHeader("HX-Request") == "true" {
		c.HTML(status, "token-manager", result)
		return
	}
	c.HTML(status, "tokens", result)
}

func (a *app) createUserToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if err := c.Request.ParseForm(); err != nil {
		a.showTokens(c, tokenPageView{Error: "无法读取表单。"}, http.StatusOK)
		return
	}
	form := c.Request.PostForm
	name, scope := strings.TrimSpace(form.Get("name")), form.Get("scope")
	days, _ := strconv.Atoi(form.Get("days"))
	if !validTokenName(name) || (scope != "app" && scope != "agent") || !validTokenDays(days) {
		a.showTokens(c, tokenPageView{Error: "请填写 1–64 个字符的名称，并选择 Token 类型和有效期。"}, http.StatusOK)
		return
	}
	t, raw, err := a.store.createToken(web.Profile(c.Request).Sub, name, scope, days, time.Now())
	if err != nil {
		a.tokenUpdateError(c, err)
		return
	}
	a.showTokens(c, tokenPageView{FreshToken: raw, FreshServiceID: t.ServiceID, Notice: "Token 已创建"}, http.StatusOK)
}

func (a *app) changeUserToken(c *gin.Context) {
	action := c.Param("action")
	t, raw, err := a.store.changeToken(web.Profile(c.Request).Sub, c.Param("id"), action, time.Now())
	if err != nil {
		a.tokenUpdateError(c, err)
		return
	}
	message := "Token 记录已移除"
	switch action {
	case "rotate":
		message = "新 Token 已签发，旧 Token 已失效"
	case "revoke":
		message = "Token 已撤销"
	}
	a.showTokens(c, tokenPageView{FreshToken: raw, FreshServiceID: t.ServiceID, Notice: message}, http.StatusOK)
}

func (a *app) tokenUpdateError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errTokenNotFound):
		c.Status(http.StatusNotFound)
	case errors.Is(err, errTokenLimit):
		a.showTokens(c, tokenPageView{Error: "Token 数量已达上限。可以移除不再使用的记录。"}, http.StatusOK)
	case errors.Is(err, errTokenInUse):
		a.showTokens(c, tokenPageView{Error: "请先撤销 Token 并撤下已登记的应用，再移除记录。"}, http.StatusOK)
	default:
		log.Printf("token management write failed: %v", err)
		a.showTokens(c, tokenPageView{Error: "保存失败，请稍后重试。"}, http.StatusOK)
	}
}
