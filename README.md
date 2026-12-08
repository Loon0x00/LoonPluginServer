# LoonPluginServer

在自己的 VPS 上发布 Loon 插件。管理后台支持提交插件文本和上传包含资源的插件文件夹，发布后可以直接复制 `.lpx` 链接。下载使用 Apple App Attest 验证和独立加密，数据保存在本地 SQLite。

## Cloudflare 部署

也可以使用 Cloudflare Pages 和 D1 部署，从私有 GitHub 仓库自动发布插件。[Cloudflare 配置与部署指南](cf_worker/README.md)

## VPS 一键部署

在使用 systemd 的 Linux VPS 上执行以下命令。

```sh
curl -fsSLo loon-plugin-server-install.sh https://raw.githubusercontent.com/Loon0x00/LoonPluginServer/main/install.sh && \
  sudo sh loon-plugin-server-install.sh
```

运行后按提示输入公网域名。脚本自动下载对应的 Linux 版本，首次安装时提示设置管理员用户名、密码和确认密码。安装完成后，服务会开机自启，并显示后台地址。

把公网 HTTPS 入口转发到 `127.0.0.1:19874`，并启用 WebSocket 转发。公网端口和证书由部署者管理。如需指定本机监听端口，查看 `sh loon-plugin-server-install.sh --help`。

打开显示的后台地址发布插件，复制下载链接后直接在 Loon 中添加。

## 前端 API

`GET /v1/plugins` 返回已发布插件列表。接口公开，支持跨域请求，成功时返回 HTTP 200 和 JSON。列表为空时返回 `{"plugins":[]}`。

```sh
curl -fsS https://plugins.example.com/v1/plugins
```

```json
{
  "plugins": [
    {
      "id": "adblock.lpx",
      "name": "广告过滤",
      "description": "过滤常见广告请求",
      "author": "Loon",
      "updatedAt": "2026-12-05T13:30:00Z",
      "downloadUrl": "https://plugins.example.com/adblock.lpx",
      "importUrl": "loon://import?plugin=https%3A%2F%2Fplugins.example.com%2Fadblock.lpx"
    }
  ]
}
```

- `id` 是发布文件名，`updatedAt` 是文件的 UTC 更新时间。同名替换会沿用原文件名和链接。
- `name`、`description`、`author` 分别来自入口文件的 `#!name`、`#!desc`、`#!author`。文件夹包读取包内根目录的 `plugin.lpx`。名称留空时使用发布文件名，简介和作者留空时返回空字符串。
- `downloadUrl` 可供用户复制。前端可以直接把 `importUrl` 用作「在 Loon 中添加」按钮的 `href`，由 Loon 完成下载授权。

## 从源码编译

```sh
./build.sh
```

需要 Go 1.23 或更新版本。Linux 目标需要 [Zig](https://ziglang.org/download/)，macOS 目标需要 Xcode 命令行工具。编译输出在 `build/`。

## 许可证

[MIT](LICENSE)。可自由使用、修改、商用和分发，分发时保留版权和许可声明。
