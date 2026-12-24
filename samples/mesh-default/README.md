# 本地测试组网证书

Unix 首次安装在本机生成测试 CA 和 server-a、server-b、server-c 的证书与私钥。签名私钥仅在生成期间使用。已有组网目录将完整保留。独立安装的测试 CA 不互信，正式部署时请使用组织 CA 和各节点独立签发的证书。源码测试使用 `make test-identities`。

Unix installations generate local test identities and discard the temporary CA signing key. Existing identities are preserved. Separate installations have independent CAs. Use your own CA and unique node credentials in production. Run `make test-identities` for source tests.
