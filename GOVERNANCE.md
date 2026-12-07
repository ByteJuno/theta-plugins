# Theta 插件市场治理规则（Governance）

本仓库严格执行 [Theta DESIGN.md §10](https://github.com/ByteJuno/Theta/blob/main/docs/DESIGN.md) 约定的公开、透明、社区共治规则：

## 1. 角色与审查门槛

市场支持 `data`、`script`（免编译脚本 ZIP）、`code` 和 `hook`，支持 SDK API Level 1 与 2（`apiLevel: 2`）。`data` / `script` 的 `signerFingerprint` 必须为 `null`；`code` 必须提供 64 位小写十六进制指纹；`hook` 可为 `null`，有签名时必须提供并严格校验指纹。

| 插件类型 | 常规审查要求 | 启动期（单人维护者） |
|---|---|---|
| **数据插件（`data`）** | 1 名审查员批准（逐项阅读外链、Skill 文本与配置） | 机主单人审查，索引标明 `reviewModel: "single_maintainer"` |
| **代码插件（`code`）** | 2 人批准（至少 1 名维护者），每版必须审 diff | 同上；有第 2 名维护者后立刻切为 `dual_review` |
| **Hook 插件（`hook`）** | 2 名维护者批准，仅收录可信作者 | 同上 |

- 作者不得审查自己的插件；与作者存在利益关系须主动回避。
- 所有审查结论与下架决定均在公开 PR / Issue 中记录。
- 界面仅展示 **「已审查此版本的源码」**（`reviewSummary: "reviewed_source"`），**绝不宣称「绝对安全」**。

## 2. 紧急下架（Revocation）

- 发现恶意行为、严重漏洞或源码与发布包不一致时，任一维护者可直接合并下架 PR（将插件 `meta.json` 或对应 `versions/<versionCode>.json` 设为 `"revoked": true` 并填写非空 `"revokedReason"`）。
- `main` 合并后 CI 自动重签并刷新 GitHub Pages 索引；已安装该版本的 Theta 客户端在刷新索引后会自动停用该插件并向用户展示下架原因（用户仍保留手动重新启用的最终决定权）。
- 紧急下架后须公开说明原因并由其他维护者复核；作者可通过 Issue 申诉。

## 3. 密钥边界

- 索引签名私钥仅存放在本仓库受保护环境 `index-signing`（仅限 `main` 分支触发），审查员与 PR CI 均无法接触私钥。
- 维护者与审查员必须开启 GitHub 两步验证（2FA）。
