# 仓库凭据检查

首次克隆后安装 Python 3 和 Gitleaks 8.24.3，执行以下命令启用本地检查。如已有自定义 Git 钩子，请在原钩子中调用检查脚本，保留已有逻辑。

```sh
git config --local core.hooksPath .githooks
scripts/check-secrets.sh --staged
scripts/check-secrets.sh --all
```

本地提交前检查暂存区。推送到任一平台前执行全历史检查，先确认已获取需要检查的分支和标签。GitHub Actions 在推送和拉取请求时复查。Gitee 端需要在本地或独立 CI 运行。扫描结果只用于定位，不能证明凭据从未外泄。

管理员文件、初始化令牌、会话、私钥和含签名私钥的专用安装包不应加入 Git。发现误报时，按具体路径和固定常量逐条核实，不要排除整个测试目录。

历史清理后，请重新克隆仓库，单独检查和迁移未提交的工作。不要从旧副本合并历史或推回旧标签。已泄露的密码和私钥必须更换，同时撤销相关会话并检查历史发布附件、备份和其他副本。

## 安全打包

- 在干净的 Git 工作区运行 `package/package-release.sh ubuntu amd64`。可替换为 `macos` 或 `arm64`。只复制清单中指定的文件。旧的私有 CA 打包变量必须取消设置。Unix 安装需要 Bash 和 OpenSSL，测试 TLS 与组网密钥在安装时生成，私钥权限为 `0600`。临时 CA 签名密钥不会安装。升级保留现有密钥和不完整的证书对，缺失文件需管理员核对后手动恢复。
- Windows 使用 `package\build-windows.bat` 或 `package\build-windows-installer.bat`，输出 ZIP 或 Setup EXE 及对应的 SHA-256 校验文件。便携包必须在空目录构建。解压后先运行 `install.cmd`，Setup 则在安装期间自动生成密钥。不要把已初始化的目录重新压缩分发。
- 两个平台均在封装之前运行 `go run ./tools/check-package <暂存目录>`，拒绝私钥标记、密钥文件、管理员数据、非占位密码、嵌套压缩包和符号链接。检查失败时不应发布旧的输出文件。发布前还应对解包目录执行 `gitleaks dir --redact=100 --config .gitleaks.toml <目录>`，核对文件清单和校验值。
- 两个本机演示脚本要求设置相同的 `SGATE_PASSWORD`。请勿复用生产密码。安装后替换占位密码，使用配置包或安全渠道同步共享密钥。密钥轮换与升级分开进行，旧包曾包含的私钥不能继续信任。

## 回归测试

运行 `go test ./tools/check-package`、`python3 scripts/test-install.py` 和 `python3 scripts/test-package-release.py`。在干净源码中设置 `SGATE_TEST_RELEASE=1` 后再执行最后一项可验证四个 Unix 包。Windows 上执行 `powershell -File scripts/test-windows-package.ps1`，测试两种架构的 ZIP、密钥初始化及重复运行。
