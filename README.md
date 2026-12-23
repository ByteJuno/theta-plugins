# Theta Official Plugin Index (`ByteJuno/theta-plugins`)

官方 **Theta** 插件市场静态签名索引仓库（无后端服务器、纯 GitHub Pages + GitHub Releases 分发、Ed25519 签名防篡改、14 天有效期防旧索引回放）。

- **主项目**：[ByteJuno/Theta](https://github.com/ByteJuno/Theta)
- **已签名索引地址**（启用密钥后自动发布）：
  - `https://bytejuno.github.io/theta-plugins/v1/index.json`
  - `https://bytejuno.github.io/theta-plugins/v1/index.json.sig`（64 字节裸 Ed25519 签名）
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
│   ├── sign_index.py           # 生成 64 字节 Ed25519 裸签名并自验
│   ├── verify_index.py         # 离线验签与有效期校验
│   └── validate_pr.py          # PR 校验 + 包体下载哈希校验 + plugin-scanner 集成
└── .github/workflows/
    ├── pr-validate.yml         # PR 只读门禁（零密钥）
    ├── publish-index.yml       # main 合并实时发布 + 每 3 天自动续签部署 GitHub Pages
    └── periodic-rescan.yml     # 每周用最新 plugin-scanner 重扫全部在架版本
```

## 提交插件或新版本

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

## 首次启用签名与 GitHub Pages

请按 [keys/README.md](keys/README.md) 在本机生成 Ed25519 密钥对，将私钥写入 `index-signing` 环境的 `INDEX_SIGNING_KEY_PEM` Secret，并提交 `keys/official-v1.pub.der` 到 `main`，随后 `publish-index.yml` 将自动签发并上线索引。

## 本地验证

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_pr.py
```

## 许可证

本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)。
