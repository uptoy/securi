#!/bin/bash
# 脆弱性フィードの自動更新（T-007）。KEV と EOL は取得CLIで更新し、鮮度を報告する。
# Retire 投影と製品勧告は署名つきピン更新を伴う手作業のため対象外（鮮度のみ報告する）。
# 失敗時は既存データを壊さない（各CLIが検証後に原子的に置換する）。終了コード1 = 要対応。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

node bin/fetch-kev.mjs || exit 1
# 投影（ランタイム用ID集合）を検証済みハッシュで再生成する
KEV_SHA="$(node --input-type=module -e 'import {readFileSync} from "node:fs"; console.log(JSON.parse(readFileSync("data/kev/SOURCE.json","utf8")).sha256)')"
node bin/project-web-kev.mjs data/kev/known_exploited_vulnerabilities.json "$KEV_SHA" data/kev-projection.json.new || exit 1
mv data/kev-projection.json.new data/kev-projection.json
node bin/fetch-eol.mjs || exit 1

node --input-type=module -e '
import { readFileSync } from "node:fs";
const now = Date.now();
const rows = [
  ["KEV", "data/kev-projection.json", (d) => d.catalogVersion],
  ["EOL", "data/eol-projection.json", (d) => (Array.isArray(d) ? d[0]?.publishedAt : d.publishedAt)],
  ["Retire投影(手作業)", "data/retire-projection.json", (d) => d.publishedAt],
  ["製品勧告(手作業)", "data/product-advisories.json", (d) => d.reviewedAt],
];
let fail = false;
for (const [name, path, pick] of rows) {
  let d;
  try { d = JSON.parse(readFileSync(path, "utf8")); } catch { console.log(`${name}: 読めない (${path})`); fail = true; continue; }
  const raw = pick(d);
  const t = Date.parse(typeof raw === "string" && /^\d{4}-\d{2}-\d{2}$/.test(raw) ? `${raw}T00:00:00Z` : raw);
  if (!Number.isFinite(t)) { console.log(`${name}: 日付が解釈できない (${String(raw)})`); fail = true; continue; }
  const age = Math.floor((now - t) / 86400000);
  console.log(`${name}: ${raw} (経過 ${age} 日)`);
  if (age > 30) fail = true;
}
if (fail) { console.error("鮮度警告: 30日を超えたフィードがあります。更新するか手作業ピンを更新してください。"); process.exit(1); }
console.log("鮮度OK: すべて30日以内です。");
'
