# sgate.cc 每日搜索检查

C 节点由 systemd 在北京时间每天 09:59 启动检查，停机期间错过的任务开机后补跑。运行时无需桌面浏览器。服务只检查、写报告，不改站点、不重复提交网址，也不向聊天发送消息。

```sh
systemctl list-timers --all sgate-seo.timer
sudo systemctl start sgate-seo.service
sudo cat /var/lib/sgate-seo/latest.json
sudo journalctl -u sgate-seo.service -n 80
```

- Google 使用站点专用账号和只读令牌。首次处理期间可能显示 isPending 为 true 且 lastDownloaded 为空。保留官网根目录的所有权验证文件。当前上传的公钥证书于 2027-12-22 到期，需提前轮换。
- 百度使用千帆标准版网页搜索。按北京时间日期缓存，每天每个目标至多尝试一次，共不超过 6 次。当天已命中的地址不重复查。查询只接受指定 HTTPS 网址的精确命中，未知不代表未收录。搜索 API 不提供普通收录提交回执。
- 百度搜索赠送额度需专用。脚本限制请求次数，无法控制账号的计费方式。若赠送策略变化或账号改为共享使用，请先暂停计时器并核实额度。
- 服务通过 LoadCredential 使用 /etc/sgate-seo/ 下的 reader.key 和 baidu-free.key。两者均属 root、权限 0600，禁止放入网站目录或源码仓库。
- 当 Google 成功处理站点地图、当天百度搜索精确命中六个网址且公开检查全部通过时，服务写入 /var/lib/sgate-seo/complete。之后计时器仍可见，但服务条件会跳过检查。共享日志中的爬虫记录不参与判定。
- 运行测试可在本目录执行 `python3 -B -m unittest -v test_check`，测试使用模拟数据，不消耗搜索额度。
