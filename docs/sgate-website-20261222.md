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
