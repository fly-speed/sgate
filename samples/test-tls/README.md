# 安装测试证书

证书与私钥随客户端和服务端安装到 `${PREFIX}/conf/`（默认 `/opt/soft/sgate/conf/`），用于本机 QUIC/WSS 安装测试，不会自动启用。本说明安装到 `${PREFIX}/samples/test-tls/README.md`。

安装程序在本机生成自签名证书和测试私钥，仅用于测试，不能用于生产。源码测试可另行执行 `make test-identities`，生成的测试材料不会打包，默认有效期为 365 天，SAN 包含 `localhost`、`127.0.0.1`、`::1`。其他 IP/域名或证书过期时请生成自己的证书。不要把该证书加入操作系统的全局信任列表。

服务端配置（默认安装路径）：

```ini
quic-listen = 127.0.0.1:1080
tls-cert = /opt/soft/sgate/conf/tls-cert.pem
tls-key = /opt/soft/sgate/conf/tls-key.pem
```

客户端配置：

```ini
server = quic://127.0.0.1:1080/tunnel
tls-ca = /opt/soft/sgate/conf/tls-cert.pem
```

其余密钥、认证及后端配置照常填写，不同工作区的测试证书不互信，请使用服务端对应的证书。客户端和服务端使用相同的 sgate.key；已有多映射配置需修改相应映射的 server。更改监听地址及证书后重启服务端进程。自定义 PREFIX 时替换上述路径。

安装目录权限为 0700，私钥为 0600，确保运行服务的账号可读取；重复安装保留已有证书/私钥，避免拆散自定义证书对。
