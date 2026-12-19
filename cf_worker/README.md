# LoonPluginServer Cloudflare Pages 部署指南

用一个 Pages 项目和一个 D1 数据库就能发布 Loon 插件。Pages 提供 HTTPS 地址并托管插件文件，随 Pages 部署的 Worker 验证 Loon 的 App Attest 并为每次下载加密，D1 保存设备公钥和防重放状态。用户可以浏览首页的插件列表，复制下载地址到 Loon。整个流程无需 VPS、R2、自有域名或自备证书。

部署使用 Cloudflare Pages 的 Git 集成。将源码和插件放在私有 GitHub 仓库，Pages 会在推送到生产分支时自动构建和发布。

同一个项目也可以公开提供规则、脚本、图标和配置。文件位置和下载地址见[第 9 节](#9-发布公开资源)。

## 1. 准备源码和工具

1. 注册并登录 [Cloudflare 控制台](https://dash.cloudflare.com/)，确认使用准备部署的账户。
2. 取得包含本目录的源码。打开终端，进入 `LoonPluginServer/cf_worker`。单独复制 `cf_worker` 目录也能构建。
3. 安装 [Node.js 22 或更新版本](https://nodejs.org/en/download)和 [Python 3.10 或更新版本](https://www.python.org/downloads/)。下文命令使用 macOS 或 Linux 的 shell。
4. 检查版本并安装锁定的依赖。

```bash
cd /你的源码路径/LoonPluginServer/cf_worker
node --version
python3 --version
npm ci
npx wrangler --version
```

首次验证还需要一台能运行支持受保护插件 v1 协议的 Loon 真机。使用 App Store 或 TestFlight 分发的版本。

## 2. 准备私有 GitHub 仓库和测试插件

[`TestPlugin/`](./TestPlugin/) 提供两个可公开的测试插件。第一次部署可以用它们验证单文件和带资源的插件包。

| 源文件 | 构建后的下载路径 | 验证内容 |
| --- | --- | --- |
| [`pages-test.lpx`](./TestPlugin/pages-test.lpx) | `/pages-test.lpx` | 单文件插件能下载、解析并加载一条域名规则。 |
| [`pages-bundle/`](./TestPlugin/pages-bundle/) | `/pages-bundle.lpx` | 插件入口和相对路径引用的 JS 一起打包，Loon 加载 JS 后能返回测试响应。 |

在 `cf_worker` 目录执行以下命令。已有同名插件时，先确认要用哪份内容，再复制对应的示例。

```bash
mkdir -p plugins
cp TestPlugin/pages-test.lpx plugins/
cp -R TestPlugin/pages-bundle plugins/
```

1. 在 GitHub 点 **New repository（新建仓库）**，可见性选择 **Private（私有）**。已有私有仓库时可以沿用。
2. 将 `cf_worker/` 的源码、`package-lock.json` 和刚准备好的 `plugins/` 提交并推送到 `main`。首次提交先只放这两个可公开的测试插件，等第 6 节验证下载保护后再添加其他插件。
3. 在 GitHub 打开 `main`，确认能看到 `cf_worker/package.json` 和 `cf_worker/plugins/`。`node_modules/` 和构建产物由 `.gitignore` 排除，Cloudflare 会自行安装依赖并生成 `dist/`。

## 3. 创建 Pages 项目并连接 GitHub

1. 打开 **Cloudflare 控制台 → Workers 和 Pages → 创建应用程序**。进入 **Pages** 创建流程，选择 **Import an existing Git repository（导入现有 Git 仓库）**。如果默认看到 Worker 创建菜单，从页面底部的 **Get started / Continue to Pages** 进入 Pages。
2. 选择 **GitHub**。首次连接时，在 GitHub 安装并授权 **Cloudflare Workers & Pages** 应用。仓库权限选 **Only select repositories（仅选定的仓库）**，选中第 2 节的私有仓库并确认。
3. 回到 Cloudflare，选择这个私有仓库，点 **Begin setup（开始设置）**，按照下表填写。

| 设置项 | 填写内容 |
| --- | --- |
| Project name（项目名称） | 选一个可用的名称，例如 `my-loon-plugins`。 |
| Production branch（生产分支） | `main`，或第 2 节实际推送的生产分支。 |
| Framework preset（框架预设） | `None`。 |
| Root directory（根目录，位于高级设置） | `cf_worker`。若 `package.json` 在 GitHub 仓库根目录，此项留空。 |
| Build command（构建命令） | `npm ci && npm run build`。 |
| Build output directory（构建输出目录） | `dist`，相对于上面配置的根目录。 |

4. 展开 **Environment variables（环境变量）**，添加 `NODE_VERSION=24` 和 `SKIP_DEPENDENCY_INSTALL=1`。这样构建使用 Node.js 24，并由上面的 `npm ci` 按锁文件安装依赖。
5. 点 **Save and Deploy（保存并部署）**。Pages 会拉取生产分支、构建并部署两个测试插件。构建成功后记下项目的生产地址，例如 `https://my-loon-plugins.pages.dev`，后续检查使用后台实际显示的地址。
6. 在项目 **Settings → Build → Branch control** 检查生产分支自动部署已启用。本文只发布生产环境，**Preview branch（预览分支）** 可以选 `None`。

`dist/_worker.js` 随 Pages 构建产物发布。此时首页可以打开，受保护下载要等 D1 和密钥配置完成后再验证。[Pages Git 部署](https://developers.cloudflare.com/pages/get-started/git-integration/) · [GitHub 仓库授权](https://developers.cloudflare.com/pages/configuration/git-integration/github-integration/#install-and-authorize-the-app) · [构建环境变量](https://developers.cloudflare.com/pages/configuration/build-image/#skip-dependency-install) · [分支部署设置](https://developers.cloudflare.com/pages/configuration/branch-build-controls/)

## 4. 创建、初始化并绑定 D1

1. 在 Cloudflare 控制台进入 **存储和数据库 → D1 SQL 数据库 → 创建数据库**。名称填 `my-loon-plugins-db`，地理位置可以保留默认设置。
2. 回到 `cf_worker` 目录，用 Wrangler 登录同一个 Cloudflare 账户并导入表结构。数据库名称用第 1 步填的值。Wrangler 要求确认时，核对远程数据库名称后继续。

```bash
npx wrangler login
npx wrangler whoami
npx wrangler d1 execute my-loon-plugins-db --remote --file=./schema.sql
```

3. 命令成功后，D1 会有 `app_attest_keys`、`used_download_challenges` 两张表和 `consume_download_challenge` 触发器。用 `--file` 一次导入完整的 [`schema.sql`](./schema.sql)，以保留触发器的多语句定义。
4. 打开 **Workers 和 Pages → 你的 Pages 项目 → Settings（设置）**，确认当前环境为 **Production（生产）**。
5. 打开 **Bindings（绑定）→ Add（添加）→ D1 database**。变量名填 `DB`，数据库选择刚创建的 `my-loon-plugins-db`，保存。

绑定在下一次部署时生效。日常发布插件继续使用这个库，设备登记、断言计数器和已消费挑战都保存在这里。[创建 D1](https://developers.cloudflare.com/d1/get-started/) · [从文件初始化 D1](https://developers.cloudflare.com/d1/wrangler-commands/#d1-execute) · [Pages D1 绑定](https://developers.cloudflare.com/pages/functions/bindings/#d1-databases)

## 5. 设置密钥和运行策略

1. 保持在 Pages 项目的 **Settings → Production**。打开 **Variables and Secrets（变量和机密）→ Add（添加）**。
2. 在终端生成随机密钥，复制整行输出，包括末尾的 `=`。

```bash
node -p "require('node:crypto').randomBytes(32).toString('base64')"
```

3. Name 填 `LOON_SERVER_SECRET`，Value 填刚生成的内容，选择 **Secret** 或 **Encrypt（加密）** 后保存。这个值用于派生服务端的挑战签名和下载封装密钥，日常发布时沿用。部署包和 Git 提交均无需包含它。
4. 打开 **Settings → Runtime（运行时）→ Fail open / closed**。在提供该选项的套餐上，设为 **Fail closed**。Functions 免费请求额度耗尽时，Pages 会返回错误页，内部插件文件仍受访问限制。
5. 如果新项目暂未显示 Runtime 设置，等第 3 节的首次构建成功后返回 Settings 检查。通过第 6 节的访问测试后，再推送你自己的插件。

部署包中的 [`_routes.json`](./_routes.json) 只将 `/rules/*`、`/scripts/*`、`/icons/*` 和 `/configs/*` 交给 Pages 直接提供。其余路径由 Worker 处理。请保留这份路由配置，确保 Worker 能拦截对内部插件文件 `/_files/*` 的直接访问。[Pages Secrets 设置](https://developers.cloudflare.com/pages/functions/bindings/#secrets) · [Fail closed 设置](https://developers.cloudflare.com/pages/functions/routing/#fail-open--closed)

## 6. 首次部署与实测

### 让 D1 和密钥在生产部署生效

1. 保存第 4、5 节的 Production 绑定和机密后，在私有仓库中修改测试插件的 `#!desc` 并推送到生产分支，触发一次新部署。这次由 Cloudflare 拉取 Git 提交、执行构建并发布 `dist/`。
2. 打开 **Workers 和 Pages → 你的 Pages 项目 → Deployments（部署）**。找到这次 Git 提交对应的 **Production** 部署，等状态变为成功。点击部署可查看依赖安装、构建和发布日志。
3. 打开项目的生产地址。首页应显示 **Loon Pages Download Test**、**Loon Pages Bundle Test** 和「复制下载 URL」，以及刚更新的测试插件简介。

### 检查 Worker、D1 和下载入口

把下面第一行换成你的 Pages 生产地址。下载路径以第 2 节的测试插件名为例。

```bash
site=https://my-loon-plugins.pages.dev
curl -i "$site/health"
curl -i "$site/db-health"
curl -i "$site/pages-test.lpx"
curl -i "$site/pages-bundle.lpx"
curl -i "$site/_files/pages-test.lpx"
curl -i "$site/_files/pages-bundle.lpx"
```

| 路径 | 预期结果 |
| --- | --- |
| `/` | 浏览器显示公开列表，可复制插件 URL。 |
| `/health` | `200`，响应中有 `"ok":true`，表示 Worker 已运行。 |
| `/db-health` | `200`，响应中有 `"ok":true,"database":"d1"`，表示绑定、两张表和触发器已就绪。 |
| `/pages-test.lpx`、`/pages-bundle.lpx` | `401`，响应头有 `WWW-Authenticate: Loon-Attest`。Loon 从这里开始下载协议。 |
| `/_files/pages-test.lpx`、`/_files/pages-bundle.lpx` | `404`。如果返回文件内容，先修正 Runtime 和路由配置，再发布自己的插件。 |

### 用 Loon 真机下载

1. 在手机上打开 Pages 首页，分别复制两个插件的下载 URL。
2. 打开支持该协议的 Loon，将两个 URL 添加到配置的插件列表。下载完成后启用插件并启动 Loon。
3. **单文件**。打开 **Loon Pages Download Test** 的详情，应能看到 `DOMAIN,pages-plugin-test.invalid,REJECT`。通过 Loon 请求 `http://pages-plugin-test.invalid/`，在连接记录里确认命中 `REJECT` 规则。仅看到网页访问失败不足以说明规则已加载，因为 `.invalid` 本身无法通过公共 DNS 解析。
4. **插件包**。通过 LoonTest 或其他经过 Loon 的 HTTP 客户端向 `http://pages-bundle-test.invalid/verify` 发起 GET。预期得到 `200`，正文为 `Loon Pages bundle OK`。这条响应来自包里的 `resources/helper.js`，用来确认本地资源引用实际生效。
5. 在 Loon 手动更新任意测试插件。文件内容相同时，Loon 沿用本地副本。也可以修改测试插件名称或规则，按第 8 节重新部署后用原地址更新，确认显示新内容。

## 7. 可选配置自定义域名

如果继续使用 `*.pages.dev`，可以跳过本节。已有域名时，可以把同一个 Pages 项目绑定到自己的域名。下面以子域名 `plugins.example.com` 为例，操作时换成你实际控制的域名。

1. 确定要绑定的主机名。使用子域名可以直接继续。使用根域名（如 `example.com`）时，先将该域名添加到创建 Pages 项目的同一个 Cloudflare 账户，并在域名注册商处改用 Cloudflare 指定的权威名称服务器，等域名在 Cloudflare 生效。
2. 打开 **Cloudflare 控制台 → Workers 和 Pages → 你的 Pages 项目 → Custom domains（自定义域名）**。点 **Set up a custom domain（设置自定义域名）**，输入完整主机名，点 **Continue（继续）**。先在 Pages 项目里添加域名，再填写指向 Pages 的 DNS 记录。
3. 按域名的 DNS 托管位置完成验证。
   - **域名已在同一个 Cloudflare 账户托管。** 核对页面显示的 DNS 记录并确认，Cloudflare 会创建 CNAME。
   - **域名的 DNS 在其他服务商。** 登录该服务商的 DNS 管理后台，为 `plugins.example.com` 添加 `CNAME`，目标填 Pages 项目显示的生产主机名，例如 `my-loon-plugins.pages.dev`。记录值只填主机名，不带 `https://` 或路径。DNS 后台如果自动补齐根域名，记录名称填 `plugins`。
4. 回到 Pages 的 **Custom domains**，等状态变为 **Active（有效）**。Cloudflare 会为自定义域名签发 HTTPS 证书。用浏览器打开 `https://plugins.example.com/`，确认 HTTPS 页面和插件列表都能正常打开。
5. 从自定义域名的首页复制插件链接。链接应以 `https://plugins.example.com/` 开头。把第 6 节命令的 `site` 改为自定义域名，再验证 `/health`、`/db-health`、受保护入口 `401` 和内部文件 `404`，最后在 Loon 添加新 URL 实测下载。
6. 已添加到 Loon 的 URL 会继续使用它原来的主机名。要切换到自定义域名，在 Loon 插件列表更新为新链接。迁移期间可以继续提供原来的 `*.pages.dev` 地址。

自定义域名和 `*.pages.dev` 使用同一个项目的部署、D1 和运行时机密。[Cloudflare Pages 自定义域名配置](https://developers.cloudflare.com/pages/configuration/custom-domains/)

## 8. 添加、更新和下架插件

维护 `plugins/` 目录中的全部插件。单文件用 `插件ID.lpx`，文件组用 `插件ID/` 目录，在根目录放 `plugin.lpx`，并按入口中的相对引用存放资源。下面两个插件的下载路径分别为 `/ad-block.lpx` 和 `/media-tools.lpx`。

```text
plugins/
├── ad-block.lpx
└── media-tools/
    ├── plugin.lpx
    └── resources/
        ├── helper.js
        └── filter.jq
```

- **添加插件**。创建新的文件或目录。ID 用小写字母、数字、连字符或下划线，以字母或数字开头，最多 64 个字符。同一 ID 只能用一种输入形式。
- **更新插件**。编辑原文件或替换目录中的入口、资源，保留原 ID。入口中的 `#!name`、`#!desc` 和 `#!author` 自动显示到首页。修改显示名称后，下载地址仍由原 ID 决定。
- **下架插件**。移出对应文件或目录并重新部署，新列表和下载入口会一同移除。全部下架时保留 `plugins/` 目录。使用 Git 时可留下 `plugins/.gitkeep`，构建会跳过这个文件。
- **发布**。将插件目录的变更推送到私有仓库的生产分支（例如 `main`）。Pages 会自动构建并发布，在项目的 **Deployments** 查看结果。每次部署包含仓库里所有仍在 `plugins/` 下的插件。

入口为 UTF-8 文本，最多 1 MiB。一个文件组最多 256 个文件、解压后最多 32 MiB，打包后每个 Pages 文件最多 25 MiB。资源路径应与入口中的相对引用一致，路径区分大小写。[Cloudflare Pages 文件大小上限](https://developers.cloudflare.com/pages/platform/limits/#file-size)

## 9. 发布公开资源

在 `cf_worker/` 下，将公开资源放在与 `plugins/` 同级的四个目录中。只需创建用到的目录，可以按需添加子目录。部署后，Pages 直接提供这些文件，下载请求不经过 Worker，无需 Loon 授权。

| 用途 | 仓库中的文件 | 下载路径 |
| --- | --- | --- |
| 规则 | `cf_worker/rules/Google.list` | `/rules/Google.list` |
| 脚本 | `cf_worker/scripts/test.js` | `/scripts/test.js` |
| 图标 | `cf_worker/icons/apps/loon.png` | `/icons/apps/loon.png` |
| 配置 | `cf_worker/configs/default.conf` | `/configs/default.conf` |

例如，将 `scripts/test.js` 推送到生产分支后，等 Pages 部署成功，在浏览器打开 `https://plugins.example.com/scripts/test.js` 即可查看脚本。请将示例域名换成自己的 Pages 域名。构建会跳过以点开头的文件和目录，公开目录及其内容不支持符号链接。

**私有仓库中的公开资源也能被任何人下载。** 请勿将密钥、私人订阅链接或需要授权的插件放进这四个目录。需要随插件保护的脚本应放在插件文件夹内，例如第 8 节的 `plugins/media-tools/resources/helper.js`，在 `plugin.lpx` 中用 `script-path=resources/helper.js` 引用。

**迁移旧地址时**，将 `cf_worker/public/rules/Google.list` 移到 `cf_worker/rules/Google.list`，同时把订阅地址从 `/public/rules/Google.list` 改为 `/rules/Google.list`。其他三类资源也按此方式移除 `public/` 前缀。旧地址返回 `404`，不会自动跳转。插件下载地址保持不变，无需更新 iOS 客户端。

## 10. 常见问题

| 现象 | 检查方法 |
| --- | --- |
| 首页或 `/health` 返回 `404` | 检查是否用了生产地址，生产部署是否成功，以及构建输出目录是否为 `dist`、其中是否直接包含 `_worker.js` 和 `_routes.json`。 |
| 在 Cloudflare 找不到私有仓库 | 到 GitHub 的 **Installed GitHub Apps** 检查 **Cloudflare Workers & Pages** 的仓库权限，确认包含这个仓库，再回到 Cloudflare 重新选择。 |
| 推送后没有生产部署 | 确认提交推送到了 Pages 的 Production branch，并检查 **Settings → Build → Branch control** 的生产分支自动部署是否开启。 |
| `/db-health` 返回 `binding_missing` | 在 Production 环境将数据库绑定为 `DB`，保存后重新部署。 |
| `/db-health` 返回 `schema_missing` | 对绑定的同一个数据库重新运行 `npx wrangler d1 execute 数据库名称 --remote --file=./schema.sql`，然后再访问健康检查。 |
| 下载入口返回 `503` | 检查 Production 的 `LOON_SERVER_SECRET` 是否保存为完整的 Base64 值，即第 5 节生成的 32 字节随机密钥。保存后重新部署。 |
| 浏览器打开插件地址返回 `401` | 这是正常的下载入口响应。把同一 URL 添加到 Loon，由 Loon 验证并下载。 |
| Loon 提示 App Attest 校验失败 | 确认使用支持 v1 的 App Store 或 TestFlight 分发版，并检查设备能否访问 Apple 的 App Attest 服务。 |
| 刚发布时，旧连接提示插件已更新 | 重新发起下载，让 Loon 获取绑定到新插件摘要的挑战。 |
| 自定义域名一直待验证或返回 `522` | 确认域名已在当前 **Pages 项目 → Custom domains** 添加，并检查 DNS 指向该项目的生产 `*.pages.dev` 主机名。 |

发布有问题时，可在 Pages 的 **Deployments** 找到上一次正常的生产部署，从菜单执行回滚。回滚后重新检查首页和下载入口，D1 继续使用当前状态。[Cloudflare Pages 回滚说明](https://developers.cloudflare.com/pages/configuration/rollbacks/)

以前通过 ZIP 创建的 Direct Upload 项目（例如 `loon-plugin-pages-test`）无法切换成内置 Git 集成。若需要保留旧项目的 `*.pages.dev` 地址，可以让 GitHub Actions 通过 Wrangler 发布到旧项目。要使用本指南的原生 Git 集成，则从第 3 节创建一个新的 Pages 项目。[Cloudflare Direct Upload 限制](https://developers.cloudflare.com/pages/get-started/direct-upload/) · [为旧项目配置 GitHub Actions](https://developers.cloudflare.com/pages/how-to/use-direct-upload-with-continuous-integration/#use-github-actions)
