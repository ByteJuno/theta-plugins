# Theta Official Plugin Index (`ByteJuno/theta-plugins`)

官方 **Theta** 插件市场静态签名索引仓库（无后端服务器、纯 GitHub Pages + GitHub Releases 分发、Ed25519 签名防篡改、14 天有效期防旧索引回放）。

- **主项目**：[ByteJuno/Theta](https://github.com/ByteJuno/Theta)
- **Telegram 频道**：[t.me/AndroidTheta](https://t.me/AndroidTheta)（版本公告、测试包与插件动态）
- **网页版插件目录**：[bytejuno.github.io/theta-plugins](https://bytejuno.github.io/theta-plugins/)（支持中英双语、搜索、分类、按下载量/更新时间排序）
- **已签名索引与统计地址**（启用密钥后自动发布）：
  - `https://bytejuno.github.io/theta-plugins/v1/index.json`
  - `https://bytejuno.github.io/theta-plugins/v1/index.json.sig`（64 字节裸 Ed25519 签名）
  - `https://bytejuno.github.io/theta-plugins/v1/stats.json`（旁路公开下载量与独立仓 Stars 统计，不影响旧版客户端严格验签）
- **发布指南与扫描规则**：见 [PLUGIN_PUBLISHING.md](https://github.com/ByteJuno/Theta/blob/main/docs/PLUGIN_PUBLISHING.md)

## 仓库结构

```text
├── config/
│   ├── market.json             # schema、reviewModel、validityDays(14)
│   └── trusted-mirrors.json    # 可选额外镜像前缀（默认空，纯 GitHub 分发）
├── keys/                       # 仅放 44 字节 X.509 SPKI DER 公钥（绝不提交私钥）
├── plugins/
│   └── <plugin.id>/
│       ├── meta.json           # 插件元信息与插件级下架状态
│       └── versions/
│           └── <versionCode>.json  # 单版本不可变清单（下载 URL、SHA-256、签名指纹、源码 commit）
├── scripts/
│   ├── market_schema.py        # 与 Theta MarketIndex.kt 逐项对齐的严格校验器
│   ├── build_index.py          # 确定性构建 v1/index.json（单调时间戳防回滚）
│   ├── build_stats.py          # 聚合 GitHub Releases 下载量与独立仓 Stars 到 v1/stats.json
│   ├── build_web.py            # 生成零外链、双语、防 XSS 的静态网页版插件商店
│   ├── issue_to_pr.py          # 将投稿 Issue 表单自动校验并转化为索引 PR 文件
│   ├── sign_index.py           # 生成 64 字节 Ed25519 裸签名并自验
│   ├── verify_index.py         # 离线验签与有效期校验
│   └── validate_pr.py          # PR 校验 + 包体下载哈希校验 + plugin-scanner 集成
└── .github/workflows/
    ├── pr-validate.yml         # PR 只读门禁（零密钥）
    ├── issue-submit.yml        # 投稿 Issue 自动拉包、扫描并创建 PR（零签名密钥）
    ├── publish-index.yml       # main 合并实时发布 + 每日刷新统计与续签部署 GitHub Pages
    └── periodic-rescan.yml     # 每周用最新 plugin-scanner 重扫全部在架版本
```

## 提交插件或新版本

支持 **Issue 表单一键投稿**（推荐）和 **手动提交 PR** 两种方式。

### 方式一：Issue 表单自动投稿（推荐）

打开 [Submit / Update Plugin](https://github.com/ByteJuno/theta-plugins/issues/new?template=submit-plugin.yml)，填写插件 ID、类型、安装包直链、源码仓库与 Commit SHA。`issue-submit.yml` 会自动下载包体、从清单提取 `version` / `versionCode` / `apiLevel`、计算 `SHA-256`、调用 `plugin-scanner` 校验并提取 APK 签名指纹，然后自动打开标准 PR（维护者审核合入即可上线）。

### 方式二：手动提交 PR

支持 `data`（数据 ZIP）、`script`（免编译脚本 ZIP）、`code`（代码 APK）与 `hook`（Hook APK）四种插件类型，以及 SDK API Level 1 和 2（版本清单可填写 `"apiLevel": 2`；索引仍按正整数校验）。`data` / `script` 包体上限为 16 MiB，`signerFingerprint` 必须为 `null`；`code` / `hook` 上限为 64 MiB，`code` 必须填写 64 位小写十六进制签名指纹，`hook` 无签名时填 `null`，有签名时填写同样格式的指纹并严格匹配扫描结果。

1. 在你的插件仓库给仓库添加 `theta-plugin` topic，通过 GitHub Actions 从精确源码 commit 构建包体并发布到 GitHub Releases（附带 artifact attestation）。
2. Fork 本仓库并添加：
   - 首次上架：`plugins/<你的插件ID>/meta.json` + `plugins/<你的插件ID>/versions/<versionCode>.json`
   - 版本更新：仅新增 `plugins/<你的插件ID>/versions/<新versionCode>.json`
3. 提交 PR：`pr-validate.yml` 会自动验证字段、拉取包体核对 `SHA-256` 与签名指纹、并运行 `plugin-scanner` 输出外链与权限审查摘要。
4. 审核通过合入 `main` 后，受保护环境 CI 在 1–2 分钟内完成 Ed25519 签名并实时部署到 GitHub Pages。

### 示例：`meta.json` 与 `versions/1.json`

`plugins/io.github.bytejuno.themes.official/meta.json`：
```json
{
  "id": "io.github.bytejuno.themes.official",
  "type": "data",
  "name": "Theta Official Themes",
  "summary": "Warm Paper, Emerald Mist, and Midnight Ink declarative themes.",
  "author": "ByteJuno",
  "repositoryUrl": "https://github.com/ByteJuno/Theta",
  "reportUrl": "https://github.com/ByteJuno/Theta/issues",
  "revoked": false
}
```

`plugins/io.github.bytejuno.themes.official/versions/1.json`：
```json
{
  "version": "1.0.0",
  "versionCode": 1,
  "apiLevel": 1,
  "sha256": "<64-char-lowercase-sha256>",
  "signerFingerprint": null,
  "mirrors": [
    "https://github.com/ByteJuno/Theta/releases/download/themes-v1/official-themes.zip"
  ],
  "reviewSummary": "reviewed_source",
  "repositoryUrl": "https://github.com/ByteJuno/Theta",
  "commit": "<40-or-64-char-lowercase-git-commit>",
  "revoked": false
}
```

> **注意**：`revoked` 为 `false` 时请**省略** `revokedReason` 字段（不要写 `null`）；`revoked` 为 `true` 时必须提供非空 `revokedReason`。

## 插件图标（可选）

将透明背景的 `icon.png` 或 `icon.webp` 放在 `plugins/<插件 ID>/` 下，与插件元数据一起提交。建议使用 128 × 128 静态图片，宽高各不超过 512 像素，文件不超过 12 KiB。两者同时存在时优先 PNG。

构建器将预览写入 `v1/stats.json` 的 `plugins[插件 ID].iconBase64`，供发现页和网页使用。缺图、文件头不符合要求或统计文件剩余空间不足时会跳过预览。图标不参与签名索引、安装校验或身份认证。安装后的图标由插件包独立提供。

## 首次启用签名与 GitHub Pages

请按 [keys/README.md](keys/README.md) 在本机生成 Ed25519 密钥对，将私钥写入 `index-signing` 环境的 `INDEX_SIGNING_KEY_PEM` Secret，并提交 `keys/official-v1.pub.der` 到 `main`，随后 `publish-index.yml` 将自动签发并上线索引。

## 本地验证

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_pr.py
```

## 许可证

本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)。
