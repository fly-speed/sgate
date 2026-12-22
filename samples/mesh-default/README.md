# 本地测试组网证书

运行 `make test-identities` 在本地生成测试 CA 证书和 server-a、server-b、server-c 的证书及私钥。构建服务端和执行 make test 也会自动生成。不同工作区的测试 CA 不互信。测试私钥会随测试安装包分发，正式部署请替换为独立签发的节点证书和私钥。

Run `make test-identities` before direct Go tests. Server builds and make test generate these fixtures automatically. Separate checkouts have independent test CAs. Packaged test keys must never be used in production.
