#!/usr/bin/env python3
"""Build a self-contained, bilingual static web directory from index.json + stats.json."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_stats import validate_stats_bytes
from market_schema import validate_index_bytes

OFFICIAL_INDEX_URL = "https://bytejuno.github.io/theta-plugins/v1/index.json"
DEFAULT_REPO_URL = "https://github.com/ByteJuno/theta-plugins"


def _escape_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_web_html(
    index_obj: dict[str, Any],
    stats_obj: dict[str, Any] | None = None,
    *,
    repo_url: str = DEFAULT_REPO_URL,
    index_url: str = OFFICIAL_INDEX_URL,
) -> str:
    snapshot = {
        "index": index_obj,
        "stats": stats_obj or {"schema": 1, "generatedAtEpochMs": 0, "plugins": {}},
        "repoUrl": repo_url,
        "indexUrl": index_url,
        "submitUrl": f"{repo_url.rstrip('/')}/issues/new?template=submit-plugin.yml",
    }
    embedded = _escape_json_for_script(snapshot)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>Theta Plugin Directory · 插件市场</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --surface: #ffffff;
      --surface-2: #eff1f5;
      --text: #14171c;
      --muted: #5f6672;
      --border: #e1e5ec;
      --accent: #0f62fe;
      --accent-soft: #e8f0ff;
      --danger: #b42318;
      --danger-soft: #fee4e2;
      --icon-bg: #f4f5f7;
      --icon-border: rgba(16, 24, 40, 0.08);
      --radius: 16px;
      --shadow: 0 1px 2px rgba(16, 24, 40, 0.05), 0 8px 24px rgba(16, 24, 40, 0.04);
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #121214;
        --surface: #1b1b1f;
        --surface-2: #26262c;
        --text: #f2f3f5;
        --muted: #a1a6b3;
        --border: #2f3038;
        --accent: #6ea8ff;
        --accent-soft: rgba(110, 168, 255, 0.16);
        --danger: #f97066;
        --danger-soft: rgba(249, 112, 102, 0.16);
        --icon-bg: rgba(255, 255, 255, 0.92);
        --icon-border: rgba(255, 255, 255, 0.24);
        --shadow: none;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans SC", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }}
    .wrap {{
      max-width: 1040px;
      margin: 0 auto;
      padding: 28px 18px 56px;
    }}
    header {{
      display: flex;
      flex-direction: column;
      gap: 16px;
      margin-bottom: 22px;
    }}
    .top-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 28px;
      letter-spacing: -0.02em;
    }}
    .brand p {{
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 14px;
    }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }}
    button, .btn {{
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 8px 13px;
      border-radius: 999px;
      font-size: 13px;
      font-weight: 500;
      text-decoration: none;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background 0.15s ease, border-color 0.15s ease;
    }}
    button:hover, .btn:hover {{
      background: var(--surface-2);
    }}
    .btn-primary {{
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }}
    @media (prefers-color-scheme: dark) {{
      .btn-primary {{ color: #0c1220; }}
    }}
    .btn-primary:hover {{ opacity: 0.92; background: var(--accent); }}
    .meta-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .pill {{
      font-size: 12px;
      padding: 5px 10px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
    }}
    .pill strong {{ color: var(--text); font-weight: 600; }}
    .install-panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 14px 16px;
      box-shadow: var(--shadow);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .install-panel[hidden] {{ display: none; }}
    code.url {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      background: var(--surface-2);
      padding: 6px 10px;
      border-radius: 8px;
      word-break: break-all;
    }}
    .controls {{
      display: flex;
      flex-direction: column;
      gap: 12px;
      margin-bottom: 18px;
    }}
    .search-sort {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }}
    input[type="search"], select {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 10px 14px;
      font-size: 14px;
      outline: none;
    }}
    input[type="search"] {{ flex: 1 1 240px; min-width: 0; }}
    input[type="search"]:focus, select:focus {{ border-color: var(--accent); }}
    .chips {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .chip {{
      padding: 6px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
      font-size: 13px;
      cursor: pointer;
    }}
    .chip.active {{
      background: var(--accent-soft);
      border-color: transparent;
      color: var(--accent);
      font-weight: 600;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 14px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
      box-shadow: var(--shadow);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}
    .card-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .card-icon {{
      width: 34px;
      height: 34px;
      padding: 4px;
      border-radius: 9px;
      object-fit: contain;
      flex-shrink: 0;
      background: var(--icon-bg);
      border: 1px solid var(--icon-border);
    }}
    .card-title {{
      flex: 1;
      overflow-wrap: anywhere;
      margin: 0;
      font-size: 17px;
      font-weight: 650;
      line-height: 1.3;
    }}
    .badges {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      flex-shrink: 0;
    }}
    .badge {{
      font-size: 11px;
      font-weight: 600;
      padding: 3px 8px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
    }}
    .badge-revoked {{
      background: var(--danger-soft);
      color: var(--danger);
    }}
    .summary {{
      margin: 0;
      font-size: 13.5px;
      color: var(--muted);
      flex: 1;
    }}
    .stats-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px 12px;
      font-size: 12px;
      color: var(--muted);
    }}
    .id-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11.5px;
      color: var(--muted);
      background: var(--surface-2);
      border-radius: 8px;
      padding: 5px 8px;
    }}
    .id-row span {{
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .mini-btn {{
      padding: 2px 8px;
      font-size: 11px;
      border-radius: 6px;
      flex-shrink: 0;
    }}
    .card-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    details {{
      border-top: 1px solid var(--border);
      padding-top: 8px;
      font-size: 12px;
      color: var(--muted);
    }}
    summary {{
      cursor: pointer;
      user-select: none;
      font-weight: 500;
    }}
    .ver-list {{
      list-style: none;
      margin: 8px 0 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}
    .ver-item {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 4px 10px;
      background: var(--surface-2);
      padding: 6px 8px;
      border-radius: 8px;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }}
    .empty {{
      text-align: center;
      color: var(--muted);
      padding: 40px 16px;
      background: var(--surface);
      border: 1px dashed var(--border);
      border-radius: var(--radius);
    }}
    footer {{
      margin-top: 32px;
      padding-top: 18px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      gap: 10px 18px;
      justify-content: space-between;
      font-size: 12.5px;
      color: var(--muted);
    }}
    footer a {{ color: var(--muted); text-decoration: none; }}
    footer a:hover {{ color: var(--text); text-decoration: underline; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="top-row">
        <div class="brand">
          <h1 id="title"></h1>
          <p id="subtitle"></p>
        </div>
        <div class="actions">
          <button type="button" id="lang-btn"></button>
          <button type="button" id="guide-btn"></button>
          <a class="btn btn-primary" id="submit-link" target="_blank" rel="noopener noreferrer"></a>
        </div>
      </div>
      <div class="meta-strip" id="meta-strip"></div>
      <div class="install-panel" id="install-panel" hidden>
        <span id="install-desc"></span>
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
          <code class="url" id="index-url-text"></code>
          <button type="button" id="copy-index-btn"></button>
        </div>
      </div>
    </header>

    <section class="controls">
      <div class="search-sort">
        <input type="search" id="search-input" />
        <select id="sort-select" aria-label="Sort"></select>
      </div>
      <div class="chips" id="filter-chips"></div>
    </section>

    <main>
      <div class="grid" id="plugin-grid"></div>
      <div class="empty" id="empty-state" hidden></div>
    </main>

    <footer>
      <div id="footer-note"></div>
      <div style="display:flex;flex-wrap:wrap;gap:14px;">
        <a href="https://t.me/AndroidTheta" target="_blank" rel="noopener noreferrer">Telegram</a>
        <a id="repo-link" target="_blank" rel="noopener noreferrer">GitHub</a>
        <a href="./v1/index.json">v1/index.json</a>
        <a href="./v1/index.json.sig">v1/index.json.sig</a>
        <a href="./v1/stats.json">v1/stats.json</a>
      </div>
    </footer>
  </div>

  <script type="application/json" id="theta-market-data">{embedded}</script>
  <script>
    (function () {{
      "use strict";
      var dataEl = document.getElementById("theta-market-data");
      var payload = JSON.parse(dataEl.textContent || "{{}}");
      var index = payload.index || {{ entries: [] }};
      var statsMap = (payload.stats && payload.stats.plugins) || {{}};
      var entries = Array.isArray(index.entries) ? index.entries : [];

      var COPY = {{
        zh: {{
          title: "Theta 官方插件市场",
          subtitle: "静态签名索引 · GitHub Releases 分发 · 无后台埋点",
          langToggle: "English",
          guideBtn: "在 Theta 中使用",
          submitBtn: "投稿插件",
          installDesc: "Theta 默认已内置官方索引；如需手动添加，请使用以下地址：",
          copy: "复制",
          copied: "已复制",
          pluginsCount: function (n) {{ return "插件：" + n; }},
          downloadsTotal: function (n) {{ return "总下载：" + n; }},
          updatedAt: function (d) {{ return "索引更新：" + d; }},
          singleReview: "单人审查",
          dualReview: "双人审查",
          searchPlaceholder: "搜索名称、ID、作者或简介…",
          sortDefault: "默认排序",
          sortDownloads: "按下载量",
          sortUpdated: "按最近更新",
          filterAll: "全部",
          typeData: "数据包",
          typeScript: "脚本",
          typeCode: "代码",
          typeHook: "Hook",
          revoked: "已下架",
          by: function (a) {{ return "作者：" + a; }},
          downloads: function (n) {{ return "下载 " + n; }},
          stars: function (n) {{ return "★ " + n; }},
          updated: function (d) {{ return "更新 " + d; }},
          downloadBtn: "下载最新版",
          sourceBtn: "源码",
          reportBtn: "反馈",
          versions: function (n) {{ return "版本记录（" + n + "）"; }},
          empty: "没有找到匹配的插件",
          footerNote: "下载量聚合自 GitHub Releases，所有包体均通过 SHA-256 校验。"
        }},
        en: {{
          title: "Theta Official Plugin Directory",
          subtitle: "Signed static index · GitHub Releases distribution · Zero telemetry",
          langToggle: "中文",
          guideBtn: "Use in Theta",
          submitBtn: "Submit Plugin",
          installDesc: "Theta includes the official index by default. Index URL:",
          copy: "Copy",
          copied: "Copied",
          pluginsCount: function (n) {{ return "Plugins: " + n; }},
          downloadsTotal: function (n) {{ return "Downloads: " + n; }},
          updatedAt: function (d) {{ return "Index updated: " + d; }},
          singleReview: "Single reviewer",
          dualReview: "Dual review",
          searchPlaceholder: "Search name, ID, author, or summary…",
          sortDefault: "Default order",
          sortDownloads: "Most downloaded",
          sortUpdated: "Recently updated",
          filterAll: "All",
          typeData: "Data",
          typeScript: "Script",
          typeCode: "Code",
          typeHook: "Hook",
          revoked: "Withdrawn",
          by: function (a) {{ return "By " + a; }},
          downloads: function (n) {{ return "Downloads " + n; }},
          stars: function (n) {{ return "★ " + n; }},
          updated: function (d) {{ return "Updated " + d; }},
          downloadBtn: "Download latest",
          sourceBtn: "Source",
          reportBtn: "Report",
          versions: function (n) {{ return "Version history (" + n + ")"; }},
          empty: "No matching plugins",
          footerNote: "Download counts aggregate GitHub Releases assets; packages are SHA-256 verified."
        }}
      }};

      var state = {{
        lang: /^zh/i.test(navigator.language || "") ? "zh" : "en",
        query: "",
        type: "",
        sort: "default"
      }};

      function safeHttpsUrl(raw) {{
        if (typeof raw !== "string") return null;
        return /^https:\\/\\//.test(raw) ? raw : null;
      }}

      function formatCount(n) {{
        var val = typeof n === "number" && n >= 0 ? n : 0;
        if (val >= 1000000) return (val / 1000000).toFixed(val >= 10000000 ? 0 : 1).replace(/\\.0$/, "") + "M";
        if (val >= 1000) return (val / 1000).toFixed(val >= 10000 ? 0 : 1).replace(/\\.0$/, "") + "k";
        return String(val);
      }}

      function formatDate(ms) {{
        if (typeof ms !== "number" || ms <= 0) return null;
        var d = new Date(ms);
        if (isNaN(d.getTime())) return null;
        return d.toISOString().slice(0, 10);
      }}

      function typeLabel(t, type) {{
        if (type === "data") return t.typeData;
        if (type === "script") return t.typeScript;
        if (type === "code") return t.typeCode;
        if (type === "hook") return t.typeHook;
        return t.filterAll;
      }}

      function el(tag, attrs, text) {{
        var node = document.createElement(tag);
        if (attrs) {{
          Object.keys(attrs).forEach(function (k) {{
            if (k === "className") node.className = attrs[k];
            else node.setAttribute(k, attrs[k]);
          }});
        }}
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
      }}

      function copyText(text, btn, t) {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(text).then(function () {{
            var old = btn.textContent;
            btn.textContent = t.copied;
            setTimeout(function () {{ btn.textContent = old; }}, 1400);
          }}).catch(function () {{}});
        }}
      }}

      function latestVersion(entry) {{
        var versions = Array.isArray(entry.versions) ? entry.versions.slice() : [];
        var active = versions.filter(function (v) {{ return !v.revoked; }});
        var pool = active.length ? active : versions;
        pool.sort(function (a, b) {{ return (b.versionCode || 0) - (a.versionCode || 0); }});
        return pool[0] || null;
      }}

      function renderStaticChrome() {{
        var t = COPY[state.lang];
        document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
        document.getElementById("title").textContent = t.title;
        document.getElementById("subtitle").textContent = t.subtitle;
        document.getElementById("lang-btn").textContent = t.langToggle;
        document.getElementById("guide-btn").textContent = t.guideBtn;
        var submitEl = document.getElementById("submit-link");
        submitEl.textContent = t.submitBtn;
        var submitHref = safeHttpsUrl(payload.submitUrl);
        if (submitHref) submitEl.href = submitHref;
        var repoHref = safeHttpsUrl(payload.repoUrl);
        if (repoHref) document.getElementById("repo-link").href = repoHref;
        document.getElementById("install-desc").textContent = t.installDesc;
        document.getElementById("index-url-text").textContent = payload.indexUrl || "";
        document.getElementById("copy-index-btn").textContent = t.copy;
        document.getElementById("search-input").placeholder = t.searchPlaceholder;
        document.getElementById("footer-note").textContent = t.footerNote;

        var totalDownloads = entries.reduce(function (acc, item) {{
          var s = statsMap[item.id];
          return acc + (s && typeof s.downloads === "number" ? s.downloads : 0);
        }}, 0);
        var meta = document.getElementById("meta-strip");
        meta.textContent = "";
        meta.appendChild(el("span", {{ className: "pill" }}, t.pluginsCount(entries.length)));
        meta.appendChild(el("span", {{ className: "pill" }}, t.downloadsTotal(formatCount(totalDownloads))));
        var updated = formatDate(index.generatedAtEpochMs);
        if (updated) meta.appendChild(el("span", {{ className: "pill" }}, t.updatedAt(updated)));
        meta.appendChild(el("span", {{ className: "pill" }}, index.reviewModel === "dual_review" ? t.dualReview : t.singleReview));

        var sortSel = document.getElementById("sort-select");
        sortSel.textContent = "";
        [
          ["default", t.sortDefault],
          ["downloads", t.sortDownloads],
          ["updated", t.sortUpdated]
        ].forEach(function (pair) {{
          var opt = el("option", {{ value: pair[0] }}, pair[1]);
          if (state.sort === pair[0]) opt.selected = true;
          sortSel.appendChild(opt);
        }});

        var chips = document.getElementById("filter-chips");
        chips.textContent = "";
        ["", "data", "script", "code", "hook"].forEach(function (type) {{
          var btn = el("button", {{
            type: "button",
            className: "chip" + (state.type === type ? " active" : "")
          }}, typeLabel(t, type));
          btn.addEventListener("click", function () {{
            state.type = type;
            renderStaticChrome();
            renderGrid();
          }});
          chips.appendChild(btn);
        }});
      }}

      function resolveLocaleText(entry, st, lang) {{
        var locales = st && st.locales && typeof st.locales === "object" ? st.locales : null;
        var name = entry.name || entry.id;
        var summary = entry.summary || "";
        if (!locales) return {{ name: name, summary: summary }};
        var normalized = String(lang || "").trim().replace(/_/g, "-").toLowerCase();
        var parts = normalized ? normalized.split("-") : [];
        var candidates = [];
        for (var i = parts.length; i >= 1; i--) {{
          var cand = parts.slice(0, i).join("-");
          if (candidates.indexOf(cand) === -1) candidates.push(cand);
        }}
        var resolvedName = null;
        var resolvedSummary = null;
        candidates.forEach(function (tag) {{
          var item = locales[tag];
          if (!item || typeof item !== "object") return;
          if (!resolvedName && typeof item.name === "string" && item.name.trim()) resolvedName = item.name;
          if (!resolvedSummary && typeof item.summary === "string" && item.summary.trim()) resolvedSummary = item.summary;
        }});
        return {{ name: resolvedName || name, summary: resolvedSummary || summary }};
      }}

      function collectSearchFields(entry, st) {{
        var fields = [entry.name, entry.id, entry.author, entry.summary];
        var locales = st && st.locales && typeof st.locales === "object" ? st.locales : null;
        if (locales) {{
          Object.keys(locales).forEach(function (tag) {{
            var item = locales[tag];
            if (!item || typeof item !== "object") return;
            if (typeof item.name === "string") fields.push(item.name);
            if (typeof item.summary === "string") fields.push(item.summary);
          }});
        }}
        return fields;
      }}

      function renderGrid() {{
        var t = COPY[state.lang];
        var q = state.query.trim().toLowerCase();
        var filtered = entries.filter(function (entry) {{
          if (state.type && entry.type !== state.type) return false;
          if (!q) return true;
          var st = statsMap[entry.id] || null;
          return collectSearchFields(entry, st).some(function (field) {{
            return typeof field === "string" && field.toLowerCase().indexOf(q) !== -1;
          }});
        }});

        filtered.sort(function (a, b) {{
          var sa = statsMap[a.id] || {{}};
          var sb = statsMap[b.id] || {{}};
          if (state.sort === "downloads") {{
            var d = (sb.downloads || 0) - (sa.downloads || 0);
            if (d !== 0) return d;
          }} else if (state.sort === "updated") {{
            var u = (sb.latestPublishedAtEpochMs || 0) - (sa.latestPublishedAtEpochMs || 0);
            if (u !== 0) return u;
          }}
          return String(a.id || "").localeCompare(String(b.id || ""));
        }});

        var grid = document.getElementById("plugin-grid");
        var empty = document.getElementById("empty-state");
        grid.textContent = "";
        if (!filtered.length) {{
          empty.hidden = false;
          empty.textContent = t.empty;
          return;
        }}
        empty.hidden = true;

        filtered.forEach(function (entry) {{
          var card = el("article", {{ className: "card" }});
          var head = el("div", {{ className: "card-head" }});
          var st = statsMap[entry.id] || null;
          if (st && st.iconBase64) {{
            var mime = st.iconBase64.startsWith("iVBOR") ? "image/png" : "image/webp";
            var icon = el("img", {{ className: "card-icon", alt: "", width: 34, height: 34, loading: "lazy" }});
            icon.onerror = function () {{ icon.remove(); }};
            icon.src = "data:" + mime + ";base64," + st.iconBase64;
            head.appendChild(icon);
          }}
          var text = resolveLocaleText(entry, st, state.lang);
          head.appendChild(el("h2", {{ className: "card-title" }}, text.name));
          var badges = el("div", {{ className: "badges" }});
          badges.appendChild(el("span", {{ className: "badge" }}, typeLabel(t, entry.type)));
          if (entry.revoked) badges.appendChild(el("span", {{ className: "badge badge-revoked" }}, t.revoked));
          head.appendChild(badges);
          card.appendChild(head);

          card.appendChild(el("p", {{ className: "summary" }}, text.summary));

          var ver = latestVersion(entry);
          var statsRow = el("div", {{ className: "stats-row" }});
          statsRow.appendChild(el("span", null, t.by(entry.author || "")));
          if (ver) {{
            statsRow.appendChild(el("span", null, "v" + ver.version + " · API " + ver.apiLevel));
          }}
          if (st) {{
            statsRow.appendChild(el("span", null, t.downloads(formatCount(st.downloads || 0))));
            if (typeof st.stars === "number") {{
              statsRow.appendChild(el("span", null, t.stars(formatCount(st.stars))));
            }}
            var upDate = formatDate(st.latestPublishedAtEpochMs);
            if (upDate) statsRow.appendChild(el("span", null, t.updated(upDate)));
          }}
          card.appendChild(statsRow);

          var idRow = el("div", {{ className: "id-row" }});
          idRow.appendChild(el("span", {{ title: entry.id }}, entry.id));
          var copyIdBtn = el("button", {{ type: "button", className: "mini-btn" }}, t.copy);
          copyIdBtn.addEventListener("click", function () {{ copyText(entry.id, copyIdBtn, t); }});
          idRow.appendChild(copyIdBtn);
          card.appendChild(idRow);

          var links = el("div", {{ className: "card-links" }});
          if (ver && !entry.revoked && !ver.revoked && Array.isArray(ver.mirrors)) {{
            var dlUrl = safeHttpsUrl(ver.mirrors[0]);
            if (dlUrl) {{
              links.appendChild(el("a", {{
                className: "btn btn-primary",
                href: dlUrl,
                target: "_blank",
                rel: "noopener noreferrer"
              }}, t.downloadBtn));
            }}
          }}
          var srcUrl = safeHttpsUrl((ver && ver.repositoryUrl) || entry.repositoryUrl);
          if (srcUrl) {{
            links.appendChild(el("a", {{
              className: "btn",
              href: srcUrl,
              target: "_blank",
              rel: "noopener noreferrer"
            }}, t.sourceBtn));
          }}
          var repUrl = safeHttpsUrl(entry.reportUrl);
          if (repUrl) {{
            links.appendChild(el("a", {{
              className: "btn",
              href: repUrl,
              target: "_blank",
              rel: "noopener noreferrer"
            }}, t.reportBtn));
          }}
          card.appendChild(links);

          var versions = Array.isArray(entry.versions) ? entry.versions.slice() : [];
          versions.sort(function (a, b) {{ return (b.versionCode || 0) - (a.versionCode || 0); }});
          if (versions.length) {{
            var details = el("details");
            details.appendChild(el("summary", null, t.versions(versions.length)));
            var list = el("ul", {{ className: "ver-list" }});
            versions.forEach(function (v) {{
              var li = el("li", {{ className: "ver-item" }});
              li.appendChild(el("span", null, "v" + v.version + " (#" + v.versionCode + ", API " + v.apiLevel + ")" + (v.revoked ? " · " + t.revoked : "")));
              var vStat = st && st.versions ? st.versions[String(v.versionCode)] : null;
              var metaParts = [];
              if (vStat && typeof vStat.downloads === "number") metaParts.push(t.downloads(formatCount(vStat.downloads)));
              if (typeof v.sha256 === "string") metaParts.push("sha256:" + v.sha256.slice(0, 12));
              li.appendChild(el("span", {{ className: "mono" }}, metaParts.join(" · ")));
              list.appendChild(li);
            }});
            details.appendChild(list);
            card.appendChild(details);
          }}

          grid.appendChild(card);
        }});
      }}

      document.getElementById("lang-btn").addEventListener("click", function () {{
        state.lang = state.lang === "zh" ? "en" : "zh";
        renderStaticChrome();
        renderGrid();
      }});
      document.getElementById("guide-btn").addEventListener("click", function () {{
        var panel = document.getElementById("install-panel");
        panel.hidden = !panel.hidden;
      }});
      document.getElementById("copy-index-btn").addEventListener("click", function () {{
        copyText(payload.indexUrl || "", this, COPY[state.lang]);
      }});
      document.getElementById("search-input").addEventListener("input", function () {{
        state.query = this.value || "";
        renderGrid();
      }});
      document.getElementById("sort-select").addEventListener("change", function () {{
        state.sort = this.value || "default";
        renderGrid();
      }});

      renderStaticChrome();
      renderGrid();
    }})();
  </script>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build static HTML plugin directory")
    parser.add_argument("--index", type=pathlib.Path, required=True)
    parser.add_argument("--stats", type=pathlib.Path, default=None)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--repo-url", type=str, default=DEFAULT_REPO_URL)
    parser.add_argument("--index-url", type=str, default=OFFICIAL_INDEX_URL)
    args = parser.parse_args(argv)

    index_obj = validate_index_bytes(args.index.read_bytes())
    stats_obj = None
    if args.stats is not None and args.stats.is_file():
        stats_obj = validate_stats_bytes(args.stats.read_bytes())
    html = render_web_html(
        index_obj,
        stats_obj,
        repo_url=args.repo_url,
        index_url=args.index_url,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(html, encoding="utf-8")
    print(f"Built {args.out} ({len(html.encode('utf-8'))} bytes, {len(index_obj['entries'])} plugins)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
