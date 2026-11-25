# Moon Home

Moon 的服务入口和监听端口清单。Gin 渲染 HTML，htmx 局部刷新主机数据和端口列表。运行环境是 Linux，依赖 iproute2 提供的 `ss`。

## 运行

在 Moon SSO 注册机密 Web 客户端，允许 `authorization_code` 和 `refresh_token`，认证方式使用 `client_secret_basic`，作用域为 `openid profile offline_access`。回调填 `https://moonl.cloud/auth/callback`，如启用反向登出，地址填 `https://moonl.cloud/auth/backchannel-logout`。

根据 `deploy/moon-home.env.example` 创建 `/etc/moon-home.env` 并设置客户端密钥。`MOON_HOME_ALLOWED_SUBJECTS` 留空时，所有已登录的 Moon SSO 账号可访问。`MOON_HOME_REGISTRY_ADMINS` 指定可以登记入口的账号。填写该客户端收到的稳定 `sub`，多个账号用逗号分隔。

构建 Linux 可执行文件，安装到 `/opt/moon-home/moon-home`。systemd 单元和 Caddy 站点示例放在 `deploy/`。将站点配置合入现有 Caddy 前先验证配置。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o moon-home .
```

## 扫描与入口

每 10 秒读取部署主机当前网络命名空间的 IPv4/IPv6 TCP、UDP 监听端口。按协议和端口合并绑定地址。普通用户可读取端口，其他进程的名称可能因系统权限而缺失。登录后可见全部扫描结果，包括尚未关联链接的端口。

`services.json` 随程序提供 Moon 的已知入口。新服务自动加入端口清单，登记管理员可以填写名称、协议、端口和现有 HTTPS 地址。登记保存在 `/var/lib/moon-home/services.json`。同一地址可以更新，也可以移除手动登记。以环境变量 `MOON_HOME_REGISTRY` 指定其他保存路径。监听状态表示相应 socket 存在。

## 应用自注册与 Agent 发现

服务目录位于 `https://moonl.cloud/catalog`，通过 Moon SSO 访问。应用登记、管理员的手动入口和内置入口一起出现在目录中。应用登记保存在注册表旁的 `services.json.apps.json`。

### 凭证

使用 Moon SSO 登录 [Token 管理](https://moonl.cloud/tokens)，选择应用自注册或 Agent 只读，再设置名称和有效期。页面只在创建和重新签发时显示完整 Token，之后可查看状态、重新签发或撤销。重新签发保留应用服务 ID，并使旧 Token 失效。应用凭证使用页面给出的服务 ID 调用登记 API，Agent 凭证可查询目录。

网页签发的凭证按 Moon SSO 账号归属，服务端仅保存校验摘要。已经撤下应用并停用凭证后，可以移除对应记录。撤销凭证后，已登记的服务仍保留在目录中。

现有 SSH 凭证继续按原有效期可用。服务器的 `/etc/moon-home.env` 中的 `MOON_HOME_MACHINE_KEY` 用于 SSH 签发的凭证，它是只留在 Moon 上的 32 个随机字节的无填充 base64url 编码。应用凭证的 ID 是它可以维护的服务 ID。

```sh
set -a
. /etc/moon-home.env
set +a
/opt/moon-home/moon-home issue-token app my-service 720h
/opt/moon-home/moon-home issue-token agent my-agent 720h
```

单次签发最长 90 天。更换签名密钥会使先前通过 SSH 签发的凭证失效。网页凭证可在 Token 管理里单独撤销。

### 自注册 API

应用首次启动时可用 `PUT` 创建资料，后续启动或发布时可用相同 ID 更新资料。请求包含 `name` 和 `url`。可选字段有 `description`、`docs_url`、`api_url`、`mcp_url`、`version`、`tags` 和 `capabilities`。URL 用 HTTPS，标签和能力用小写标识符。所有资料会进入共享目录，请把口令、令牌和含凭证的地址留在应用侧。

```sh
curl -X PUT https://moonl.cloud/api/v1/services/my-service \
  -H "Authorization: Bearer $MOON_HOME_APP_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"name":"My Service","url":"https://my-service.moonl.cloud/","description":"Design review","tags":["design"],"capabilities":["review"]}'
```

新登记返回 `201`，更新返回 `200`。应用可用 `GET /api/v1/services/{id}` 查看自己的资料，用 `DELETE /api/v1/services/{id}` 撤下自己的条目。内置服务 ID 保留给 Moon Home。Agent 凭证也可读取 `GET /api/v1/services`，支持 `q`、`tag`、`capability`、`limit` 和 `offset` 查询参数，并可按 ID 读取详情。

### MCP

在 Agent 的 MCP 客户端设置 Streamable HTTP 地址 `https://moonl.cloud/mcp`，请求头使用 `Authorization: Bearer <agent-token>`。`list_services` 支持关键词、标签、能力和分页，`get_service` 接受 `id`。工具只返回目录资料。服务各自管理自己的权限和登录。
