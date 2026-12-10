# 通过 Nginx 访问 Web 管理界面

## HTTPS 入口与 HTTP 后端

本例中，浏览器访问 `https://sgate-aliyun.webcool.cn/admin/`，Nginx 终止 TLS，再通过本机 HTTP 访问 `http://127.0.0.1:8081/admin/`。**浏览器入口与后端连接的协议分别配置**：外部使用 HTTPS，不代表后端也必须使用 HTTPS。

先启用 sgate 的 `admin_enabled`，确认实际监听端口及协议。服务端管理入口固定为 `/admin/`；8081 是本例部署使用的端口，实际监听由服务配置决定，不应通过旧的 `admin_listen` 参数设置。证书和端口按部署环境替换。

在 Nginx 的 `http` 块内添加以下 `server` 块；已有该域名的 HTTPS 虚拟主机时，将两个 `location` 合并进去，避免重复定义虚拟主机：

```nginx
server {
    listen 443 ssl;
    server_name sgate-aliyun.webcool.cn;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location = /admin {
        return 301 /admin/;
    }

    location ^~ /admin/ {
        # 不加末尾斜杠，保留 /admin/ 前缀。
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Port $server_port;

        # 按实际上传文件大小和操作耗时调整。
        client_max_body_size 16m;
        proxy_connect_timeout 10s;
        proxy_read_timeout 90s;
        proxy_send_timeout 90s;
    }
}
```

该配置只代理管理入口，包含页面、`/admin/assets/` 静态资源和 `/admin/api/` API。业务 `/tunnel`、`/vpn` 等入口需要各自的代理配置，见[部署参考中的 HTTP 反向代理](reference.md#http-反向代理)。管理界面本身无需配置 WebSocket Upgrade。

`proxy_pass http://127.0.0.1:8081;` 保留原始请求路径；改成 `proxy_pass http://127.0.0.1:8081/;` 会在上述 `/admin/` location 中替换掉匹配前缀，导致管理页面或 API 路径错误。若 sgate 后端实际启用了 TLS，则应使用 `https://`，并配置后端证书信任和名称校验，而不是照搬本例的 HTTP。

sgate 使用 `X-Forwarded-Proto` 确定浏览器侧协议和登录 Cookie 的 `Secure` 属性。Nginx 应使用 `$scheme` 覆盖该请求头且只设置一次，不直接透传浏览器提交的同名头。当前管理模块不要求配置 `admin_trusted_proxies`，也不通过 `Origin`、`Sec-Fetch-Site` 或代理来源白名单限制访问；管理员认证、会话和 CSRF 校验仍然有效。按需要通过监听地址、防火墙或安全组限制对后端端口的直接访问。

## 应用与验证

修改前备份配置；以下路径适用于 Nginx 安装在 `/opt/soft/nginx` 的环境：

```sh
sudo cp -p /opt/soft/nginx/conf/nginx.conf \
    /opt/soft/nginx/conf/nginx.conf.bak-$(date +%Y%m%d-%H%M%S)
# 编辑配置后，只有检查成功才平滑重载。
sudo /opt/soft/nginx/sbin/nginx -t && \
    sudo /opt/soft/nginx/sbin/nginx -s reload
```

在服务器上先检查后端，再检查 HTTPS 入口。使用 GET，避免将只支持 GET 的静态入口对 HEAD 的拒绝误判为故障；保留正常 TLS 证书校验：

```sh
curl -sS -o /dev/null -w 'backend: %{http_code}\n' \
    http://127.0.0.1:8081/admin/
curl -sS -o /dev/null -w 'proxy: %{http_code}\n' \
    https://sgate-aliyun.webcool.cn/admin/
curl -sS -o /dev/null -w 'javascript: %{http_code}\n' \
    https://sgate-aliyun.webcool.cn/admin/assets/app.js
curl -sS https://sgate-aliyun.webcool.cn/admin/api/status
```

页面、静态资源和状态接口应返回 200。再用浏览器登录并读取配置，确认登录后 API 正常、HTTPS 会话 Cookie 具有 `Secure` 和 `HttpOnly` 属性。仅页面返回 200 不能证明登录和 API 均可用。

## 502 问题排查与本次修复记录

2026-12-10，在 `sgate-aliyun.webcool.cn`（39.97.46.27）发现：直连 `http://sgate-aliyun.webcool.cn:8081/admin/` 正常，经 `https://sgate-aliyun.webcool.cn/admin/` 返回 502。

检查 `/opt/soft/nginx/conf/nginx.conf` 后发现，该虚拟主机将后端写为：

```nginx
proxy_pass https://127.0.0.1:8081;
```

但 8081 实际提供明文 HTTP。Nginx 错误日志给出了对应证据：

```text
SSL_do_handshake() failed (... wrong version number)
while SSL handshaking to upstream
upstream: "https://127.0.0.1:8081/admin/"
```

这是后端协议不匹配，并非 sgate 拒绝反向代理请求。修复只将该行改为 `proxy_pass http://127.0.0.1:8081;`，通过配置检查后平滑重载 Nginx，未修改 sgate 代码或重启 sgate。

修复后通过有效 TLS 校验验证：管理页面及 app.js、app.css、i18n.js 均返回 200；管理员登录、认证后的配置读取正常；Cookie 包含 `Secure`、`HttpOnly` 和 `SameSite=Strict`。同时 A 到 B 的 VPN IP `10.77.2.1` ping 3 次全部成功。

原配置备份：`/opt/soft/nginx/conf/nginx.conf.bak-20261210-215117-sgate-http-upstream`。

遇到类似问题时，先对照请求时间查看错误日志，再按错误类型处理：

```sh
sudo tail -n 50 /opt/soft/nginx/logs/error.log
```

| 现象或日志 | 检查方向 |
| --- | --- |
| 502，`SSL_do_handshake()` / `wrong version number` | 核对 `proxy_pass` 的 HTTP/HTTPS 与后端实际协议是否一致 |
| 502，`connect() failed` / `Connection refused` | 核对监听地址、端口和后端进程状态 |
| 504 或 `upstream timed out` | 检查后端响应、网络可达性及代理超时 |
| 页面或静态资源/API 返回 404 | 检查 location 匹配和 `/admin/` 是否被重写或剥离 |
| 页面可开但登录或保存失败 | 查看具体 API 响应，核对 Cookie、转发协议头、CSRF 和上传大小限制；不要通过关闭认证或 CSRF 解决 |

`nginx -t` 通过只能说明配置可加载，无法发现 HTTP/HTTPS 回源协议不匹配，因此仍需执行实际请求验证。
