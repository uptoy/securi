#!/usr/bin/env bash
# CI（.github/workflows/poc-checks.yml の poc ジョブ）と同じ手順を、
# Linux・Node 22 の Docker コンテナで実行する。push 前の確認用。
#
# - 手順は poc-checks.yml の `- run:` から読み取る（ワークフローとずれない）。
# - 作業ツリー（追跡済み + 未追跡で .gitignore 対象外のファイル）の写しをコンテナ内に作る。
#   手元のファイル・node_modules・docs/generated は書き換えない。
# - 対象外（T-042、明示）: poc-checks.yml の secrets ジョブ、
#   security-policy.yml、poc-mutation-nightly.yml、actions-usage-check.yml は
#   この手順に含まれない。「ci:local が通った」は poc ジョブ同等を意味し、
#   上記ジョブ/ワークフローの代替にはならない。
# - コンテナイメージは poc/.nvmrc（"22"）から node:22 で浮動する
#   （22系の最新minorに寄る。厳密な再現が必要な場合は .nvmrc の版を明示すること）。
# - 使い方: cd poc && npm run ci:local
set -euo pipefail

repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
version=$(tr -d '[:space:]' < "$repo/poc/.nvmrc")
image="node:${version}"
# 公開イメージの取得に認証は不要。手元の設定にある認証補助（credsStore）が無い環境でも動くよう、
# 認証設定の無い一時的な DOCKER_CONFIG を使う（手元の ~/.docker は変更しない）。
export DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
[ -n "${DOCKER_HOST:-}" ] || DOCKER_HOST=$(docker --config "$HOME/.docker" context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)
[ -z "${DOCKER_HOST:-}" ] || export DOCKER_HOST
command -v docker >/dev/null || { echo 'ci-local: docker が必要です' >&2; exit 2; }

echo "ci-local: ${image} で poc-checks.yml の手順を実行します"
( cd "$repo" && git ls-files -co --exclude-standard -z | COPYFILE_DISABLE=1 tar --null --no-xattrs -cf - -T - 2>/dev/null ) | docker run --rm -i --user node \
  -e CI=true \
  "$image" bash -ec '
    mkdir /tmp/work && tar -C /tmp/work -xf -
    cd /tmp/work
    git init -q && git add -A && git -c user.name=ci-local -c user.email=ci-local@localhost commit -qm snapshot
    node -e "
      const lines = require(\"fs\").readFileSync(\".github/workflows/poc-checks.yml\", \"utf8\").split(\"\n\");
      const start = lines.findIndex((l) => /^  poc:\s*$/.test(l));
      const steps = [];
      for (let i = start + 1; i < lines.length && !/^  \S/.test(lines[i]); i++) {
        const m = lines[i].match(/^(\s*)- run:\s*(.*)$/);
        if (!m) continue;
        if (m[2].trim() === \"|\") {
          const body = [];
          const indent = m[1].length + 4;
          while (i + 1 < lines.length && (lines[i + 1].trim() === \"\" || lines[i + 1].search(/\S/) >= indent)) body.push(lines[++i].slice(indent));
          steps.push(body.join(\"\n\").trim());
        } else steps.push(m[2].trim());
      }
      require(\"fs\").writeFileSync(\"/tmp/steps.json\", JSON.stringify(steps));
    "
    cd /tmp/work/poc
    n=$(node -p "require(\"/tmp/steps.json\").length")
    for i in $(seq 0 $((n - 1))); do
      step=$(node -p "require(\"/tmp/steps.json\")[$i]")
      echo "::: [$((i + 1))/$n] $step"
      if ! bash -ec "$step" > /tmp/step.log 2>&1; then
        if grep -q "not ok" /tmp/step.log; then
          grep -E -A14 "^\s*not ok" /tmp/step.log | grep -v "^\s*# Subtest" | head -80
        else
          tail -40 /tmp/step.log
        fi
        echo "ci-local: FAILED at step $((i + 1)): $step"
        exit 1
      fi
    done
    echo "ci-local: ALL PASSED ($n steps)"
  '
