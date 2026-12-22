# sgate 官网更新、发布与收录复查工作总结

2026 年 12 月 22 日

[sgate 官网](https://sgate.cc/)已完成中英文页面更新，所有入口统一使用 HTTPS。上线验证时，6 个页面均返回 HTTP 200。Google 已接受站点地图提交，仍待正式处理。百度搜索暂未精确命中这 6 个网址，收录情况有待确认。

## 1. 中英文网站更新

- 同步更新中文和英文的首页、使用指南及关于页面，支持在对应页面之间切换语言。
- 将客户端和服务端管理界面截图更新至 2.0.1 版本，中文页面使用中文截图，英文页面使用英文截图。
- 为各页面配置独立的标题、摘要和社交分享信息。

## 2. HTTPS 发布与搜索优化

官网由 C 节点上的 Nginx 提供静态页面。主域名和 www 子域名共用一张覆盖两个域名的 HTTPS 证书。

| 入口 | 预期行为 |
| --- | --- |
| `http://sgate.cc`、`http://www.sgate.cc`、`https://www.sgate.cc` | 301 跳转到 `https://sgate.cc`，保留路径和查询参数 |
| `https://sgate.cc` | 直接提供网站内容，使用覆盖两个域名的 HTTPS 证书 |

[站点地图](../www/sitemap.xml)列出以下 6 个规范地址。[robots.txt](../www/robots.txt)允许抓取并声明站点地图。页面通过 canonical 指定自身规范地址，通过 hreflang 关联中文、英文和默认语言版本。

| 页面 | 中文 | 英文 |
| --- | --- | --- |
| 首页 | [首页](https://sgate.cc/) | [Home](https://sgate.cc/index.en.html) |
| 文档 | [使用指南](https://sgate.cc/docs.html) | [Guide](https://sgate.cc/docs.en.html) |
| 关于 | [关于](https://sgate.cc/about.html) | [About](https://sgate.cc/about.en.html) |

发布时保留 `www/` 中的 Google 和百度所有权验证 HTML 文件。Google 个人账号和 C 上的服务账号各有验证文件，不能只留一个。私钥、API Key 和检查报告均不得放入网站根目录。

## 3. 搜索平台接入与实测

### Google

Search Console 网页添加受限用户时多次提示找不到服务账号邮箱。经授权，改用 Site Verification API 和 HTML 文件验证，将 `https://sgate.cc/` 登记为专用服务账号的资源。**服务账号拥有该站点的所有者权限**，日常任务只请求 `webmasters.readonly` 令牌。C 实测已由 HTTP 403 恢复为可读取站点地图报告。

Google 已接受 [sitemap.xml](https://sgate.cc/sitemap.xml) 的提交。首次复查时，实时网址测试能获取完整 XML，正式报告仍显示 `isPending=true`、`lastDownloaded=null`、错误及警告均为 0。实时测试成功和提交回执均不能代替正式处理结果。

### 百度

百度普通收录的 Sitemap 当日提交上限为 0，已对 6 个页面执行手动提交，未取得逐页确认回执。C 使用千帆标准版网页搜索，将搜索范围限定为 `sgate.cc`，逐条比对返回的网址。该接口无法追溯普通收录提交结果。

- 密钥仅勾选应用开发的 `ReadApp`，可读取当前及将来新增的应用信息。未授予模型、应用调用、知识库或写入权限。
- 6 次实测均收到正常响应，赠送余额从 50 次降至 44 次。同日重跑后缓存校验值一致。当前为按量后付费模式，任务依赖专用赠送额度，每个北京时间自然日最多请求 6 次。若额度变化或账号改为共享使用，应先暂停计时器核查费用风险。
- 本轮精确命中 **0/6**。报告用 `unknown` 表示未能确认，用 `exact_search_hit` 表示搜索结果命中规范网址。未命中不能证明页面未收录，爬虫访问日志也不能证明已建立索引。

## 4. 官网自动复查与日常维护

检查程序和单元文件位于 [scripts/sgate-seo](../scripts/sgate-seo/README.md)。C 的 `sgate-seo.timer` 已启用，每天北京时间 **09:59** 执行，停机错过后补跑。两次独立运行均成功，本机任务已暂停，不需要保持 Firefox 登录。

在 C 上执行以下命令查看下次运行时间、最近报告和执行日志。

```sh
systemctl list-timers --all sgate-seo.timer
sudo cat /var/lib/sgate-seo/latest.json
sudo journalctl -u sgate-seo.service -n 80 --no-pager
```

需要立即复查时运行 `sudo systemctl start sgate-seo.service`。百度同日复用缓存。服务退出码为 0 只表示检查流程完成，还应查看报告中的 `public`、`google`、`baidu_search`、`baidu` 和 `complete`。

当官网检查全部通过、Google 正式处理站点地图成功且百度当天精确命中全部 6 个网址时，程序写入 `/var/lib/sgate-seo/complete`。之后 systemd 跳过检查，计时器仍可见。服务器只记录结果，不会自动修复网站、重新提交链接或发送聊天报告。

### 后续维护

1. Google 持续等待时，先对照正式报告时间与 Nginx 日志，区分 Googlebot 和 Google-InspectionTool。若返回 403，核对站点前缀、所有权验证文件和服务账号授权。
2. 百度返回 `request_failed` 时，检查凭据、赠送余额及服务状态。若查询成功但没有精确命中，保留未知状态，等待下次复查。
3. 在 **2027 年 12 月 22 日** 前轮换服务账号公钥证书。轮换后重新读取正式报告，确认新凭据生效。调整官网页面时同步维护站点地图、脚本中的目标路径和测试用例。

## 5. 官网 SSL 证书自动续期

C 节点使用 Let's Encrypt 为 `sgate.cc` 和 `www.sgate.cc` 签发同一张证书。即使 www 只做跳转，也必须先通过 TLS 校验。官网续期独立于上面的搜索收录复查，收录达标后仍会持续运行。

### 续期机制与配置

- C 上的 `certbot.timer` 每天随机安排两次检查，开机自动启用，停机错过后补跑。部署时的 Certbot 1.21.0 默认在到期前 30 天进入续期窗口。无需再设置每三个月执行一次的 cron 任务。
- `certbot.service` 运行 `certbot -q renew`。现有 `/etc/letsencrypt/renewal/sgate.cc.conf` 使用 `webroot`，两个域名的验证目录根路径均为 `/opt/soft/nginx/html/sgate`。两者的 HTTP 80 端口都要允许访问 `/.well-known/acme-challenge/`，该路径优先于全站跳转。
- 官网 Nginx 从 `/etc/letsencrypt/live/sgate.cc/` 读取 `fullchain.pem` 和 `privkey.pem`。续期成功后，现有 `renew_hook` 执行 `/opt/soft/nginx/sbin/nginx -t && /opt/soft/nginx/sbin/nginx -s reload`。不要把私钥复制到网站目录或 Git 仓库。
- Certbot 命令成功后，即使本次无需换证，systemd 也通过 [sgate-verify.conf](../scripts/sgate-ssl/sgate-verify.conf) 调用 [sgate-cert-renew](../scripts/sgate-ssl/sgate-cert-renew) 的 `--check`。脚本分别以两个域名连接 `127.0.0.1:443`，校验证书链、域名及与磁盘 `cert.pem` 的 SHA-256 指纹是否一致。首次失败后等 2 秒复查，仍失败才检查 Nginx 配置并平滑重载一次，3 秒后再次验证。验证仍失败或证书将在 7 天内过期时，任务报错并写入日志。

### 部署或更新

以下步骤适用于已有上述证书、续期配置和 Nginx 站点的 C 节点。先用 `sudo certbot certificates` 确认存在名为 `sgate.cc` 的证书及两个域名。若缺失，先恢复证书和续期配置或完成首次签发。安装脚本本身不会首次签发证书。

在 C 节点的项目根目录执行以下命令。脚本和配置安装在网站公开目录之外。

```sh
bash -n scripts/sgate-ssl/sgate-cert-renew
sudo /opt/soft/nginx/sbin/nginx -t
sudo install -D -m 0755 scripts/sgate-ssl/sgate-cert-renew /usr/local/sbin/sgate-cert-renew
sudo install -D -m 0644 scripts/sgate-ssl/sgate-verify.conf /etc/systemd/system/certbot.service.d/sgate-verify.conf
sudo systemctl daemon-reload
sudo systemctl enable --now certbot.timer
```

### 验证与实测记录

```sh
systemctl is-enabled certbot.timer
systemctl list-timers --all certbot.timer
sudo /usr/local/sbin/sgate-cert-renew --dry-run
sudo systemctl start certbot.service
systemctl show certbot.service -p Result -p ExecStartPost
sudo journalctl -u certbot.service -n 30 --no-pager
sudo openssl x509 -in /etc/letsencrypt/live/sgate.cc/cert.pem -noout -dates -ext subjectAltName
```

`--dry-run` 使用测试环境验证续期，不替换正式证书。启动 `certbot.service` 会按正常续期条件检查并执行后置校验。应看到计时器为 `enabled`、有下次执行时间、服务返回 `Result=success` 且 `ExecStartPost` 退出码为 0。一次性服务执行完显示 `inactive` 属正常现象。

再从外部网络检查两个 HTTPS 入口，保留首次响应以核对跳转。

```sh
curl -sSI https://sgate.cc/
curl -sSI 'https://www.sgate.cc/docs.html?check=1'
```

预期主站返回 200，www 返回 301 且 `Location` 为 `https://sgate.cc/docs.html?check=1`。

**2026 年 12 月 22 日部署验证**通过了两个域名的模拟续期，正式检查和后置校验均成功。两个 HTTPS 首页跟随跳转后均返回 200。当时证书到期时间为北京时间 2027 年 3 月 22 日 08:38:04。此次未到续期窗口，未更换正式证书。后续以实时查询为准。

### 故障排查

| 现象 | 排查与处理 |
| --- | --- |
| 没有下次运行时间 | 用 `systemctl status certbot.timer` 和 `systemctl cat certbot.service` 核对定时器与后置配置。修改配置后重新加载 systemd 并启用计时器。 |
| 模拟续期报超时、403 或 404 | 查 `sudo tail -n 80 /var/log/letsencrypt/letsencrypt.log`，确认报错域名的 A 和已配置的 AAAA 记录指向正确入口，公网可访问 TCP 80。用 `sudo /opt/soft/nginx/sbin/nginx -T` 核对两个域名的验证路径与 webroot，排除跳转、鉴权或拦截。修复后重跑模拟续期。 |
| 磁盘已换证，线上仍提供旧证书 | 查服务日志和两个 HTTPS 站点的证书路径。C 上官网使用 `/opt/soft/nginx/sbin/nginx`，避免误操作系统自带的 Nginx。修复配置后执行 `sudo /usr/local/sbin/sgate-cert-renew --check`，该命令必要时会重载。若本机通过而公网失败，核查 DNS、代理和其他 TLS 终止点。 |
| 剩余有效期不足 7 天或服务失败 | 立即查看 `journalctl` 和 Certbot 日志，区分签发失败与后置校验失败。排除签发问题后运行 `sudo /usr/local/sbin/sgate-cert-renew renew`，仅检查官网证书并按需续期。复核到期时间和公网入口，避免反复强制签发。 |

当前任务通过 systemd 退出状态和日志记录异常，未配置主动通知。
