# goAuthenticator

一个基于终端的 Google Authenticator（TOTP）工具，使用 Go 编写，并通过 `go-keyring` 将密钥保存到系统凭据管理器 / 密钥库中。

## 功能

- TUI 界面，支持列表浏览、查看、添加、删除密钥
- 支持粘贴 `otpauth://totp/...` 链接快速导入
- 密钥保存到系统 keyring，而不是明文文件
- 验证码使用 ASCII 大数字显示
- 自动识别系统语言并切换为中文、英文或日文
- 其他语言自动回退为英文界面

## 依赖

- Go 1.24+
- 支持系统 keyring
  - Windows: Credential Manager
  - macOS: Keychain
  - Linux: Secret Service / Keyring

## 本地运行

```bash
go run .
```

## 本地构建

```bash
go build .
```

## 使用说明

启动后可使用以下快捷键：

- `up` / `down`: 选择密钥
- `enter`: 查看当前密钥验证码
- `a`: 添加新密钥
- `d`: 删除当前密钥
- `esc`: 返回
- `q`: 退出

添加密钥时，直接粘贴类似下面的链接并按 `Enter`：

```text
otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example
```

## 存储方式

程序会将数据保存到系统凭据管理器中：

- 每个 TOTP secret 单独保存
- 元数据索引也保存在 keyring 中
- 不会在项目目录中生成明文密钥文件

## 自动发布

仓库包含 GitHub Actions 工作流：

- 推送到 `main` 分支时自动编译
- 自动生成日期 + git 短版本号命名的 pre-release
- 自动上传多平台构建产物

生成的 pre-release 名称示例：

```text
20260714-52e4d59
```

## GitHub Actions 产物

工作流会生成以下平台的可执行文件压缩包：

- Windows amd64
- Windows arm64
- Linux amd64
- Linux arm64
- macOS amd64
- macOS arm64
