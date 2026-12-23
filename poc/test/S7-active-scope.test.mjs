import { getOwnTarget } from '../src/own-host.mjs';
// 担当 S7（r2）：能動的診断の範囲と、Web 診断の配布物からの分離。
// 実行するのは単体の検査とファイルの読み取りだけ（ツールの起動・外部への通信はしない）。
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { DEFAULT_LAB_TOOLS, LAB_TOOLS, NIKTO_TUNING, NUCLEI_N1_EID, WAPITI_MODULES, labToolArgs, resolveTrivyCacheDir, runDetailLab, zapIncludePattern, } from '../src/modes.mjs';
const POC = fileURLToPath(new URL('..', import.meta.url));
const LAB = 'http://127.0.0.1:3000/';
const PATHS = Object.freeze({ file: '/fixture/out', sessionDir: '/fixture/session', homeDir: '/fixture/home', planFile: '/fixture/plan.yaml' });
const valueAfter = (args, flag) => {
    const value = args[args.indexOf(flag) + 1];
    if (value === undefined)
        throw new Error(`missing value after ${flag}`);
    return value;
};
test('Nikto は既定の詳細診断に入らず、CLI の既定の工程にも無い（--tools nikto のオプトインだけ）', async () => {
    assert.deepEqual([...DEFAULT_LAB_TOOLS], ['nuclei', 'wapiti', 'zap']);
    assert.ok(Object.isFrozen(DEFAULT_LAB_TOOLS));
    assert.ok(LAB_TOOLS.includes('nikto'), 'オプトインの工程としては残す（内部用の詳細診断）');
    const cli = await readFile(join(POC, 'bin/diagnose.mjs'), 'utf8');
    const defaults = /args\.tools \?\? '([^']+)'/.exec(cli)?.[1];
    assert.equal(defaults, 'nuclei,wapiti,zap');
});
test('Wapiti は Nikto の DB を使う nikto モジュール、非公開ファイルの探索、総当たり、外部への帯域外通信のモジュールを使わない', () => {
    const args = labToolArgs('wapiti', { target: LAB, ...PATHS });
    const modules = valueAfter(args, '-m').split(',');
    assert.deepEqual(modules, [...WAPITI_MODULES]);
    for (const banned of ['nikto', 'backup', 'buster', 'file', 'htaccess', 'brute_login_form', 'ssrf', 'xxe', 'exec', 'wp_enum', 'drupal_enum']) {
        assert.ok(!modules.includes(banned), banned);
    }
    assert.equal(valueAfter(args, '--scope'), 'folder');
    assert.equal(valueAfter(args, '--max-scan-time'), '300');
    assert.equal(valueAfter(args, '-u'), LAB);
});
test('Nuclei は探索・総当たり・帯域外・侵入系のタグを除外し、対話と更新確認を止め、送信速度に上限を付ける', async () => {
    const args = labToolArgs('nuclei', { target: LAB, ...PATHS });
    const excluded = valueAfter(args, '-etags').split(',');
    for (const tag of ['exposure', 'panel', 'oast', 'intrusive', 'dos', 'fuzz', 'brute-force', 'default-login', 'token-spray', 'ssrf', 'rce', 'lfi', 'file-upload']) {
        assert.ok(excluded.includes(tag), tag);
    }
    assert.ok(args.includes('-ni') && args.includes('-duc'));
    assert.equal(valueAfter(args, '-rl'), '20');
    assert.equal(valueAfter(args, '-u'), LAB);
    // N1 M1: -tags 実行はそのままに、GET-only フィルタ外 480 id の除外マニフェストを -eid で渡す。
    assert.equal(valueAfter(args, '-tags'), 'misconfig,tech,cve,xss,sqli');
    assert.equal(valueAfter(args, '-eid'), NUCLEI_N1_EID);
    assert.ok(isAbsolute(NUCLEI_N1_EID) && NUCLEI_N1_EID.endsWith(join('tools', 'lab', 'manifests', 'nuclei-n1-tagged-fails-eid.txt')));
    assert.ok(existsSync(NUCLEI_N1_EID), 'vendored な除外マニフェストが存在する');
    const manifestIds = (await readFile(NUCLEI_N1_EID, 'utf8')).split(/\r?\n/).filter(Boolean);
    assert.equal(manifestIds.length, 480);
    // javascript: 実行ブロックを持つ 2 件が除外に含まれ、Lab 実行でテンプレート JavaScript を実行しない。
    assert.ok(manifestIds.includes('cookies-without-httponly'));
    assert.ok(manifestIds.includes('cookies-without-secure'));
});
test('Nikto（オプトイン）は 49b（管理画面・既定ファイルの探索なし）と -nocheck（外部への更新確認なし）で動かす', () => {
    const args = labToolArgs('nikto', { target: LAB, ...PATHS });
    assert.equal(NIKTO_TUNING, '49b');
    assert.equal(valueAfter(args, '-Tuning'), '49b');
    assert.ok(args.includes('-nocheck'));
    assert.equal(valueAfter(args, '-maxtime'), '300s');
});
test('ZAP は待ち受けを 127.0.0.1 に限り、対象のパターンはポートの直後で区切る（別ポート・userinfo で範囲外へ広がらない）', async () => {
    const joined = labToolArgs('zap', { target: LAB, ...PATHS }).join(' ');
    assert.match(joined, /-config oast\.callback\.localaddr=127\.0\.0\.1/);
    assert.match(joined, /-config callback\.localaddr=127\.0\.0\.1/);
    const pattern = new RegExp(`^(?:${zapIncludePattern(LAB)})$`);
    for (const url of ['http://127.0.0.1:3000', 'http://127.0.0.1:3000/', 'http://127.0.0.1:3000/rest/products/search?q=apple']) {
        assert.ok(pattern.test(url), url);
    }
    for (const url of ['http://127.0.0.1:30001/', 'http://127.0.0.1:3000@evil.example/', 'http://127.0.0.1:3000.evil.example/',
        'https://127.0.0.1:3000/', 'http://127.0.0.10:3000/']) {
        assert.ok(!pattern.test(url), url);
    }
    // 計画のテンプレートは、対象のパターンをコンテキストの includePaths で使う（置換先が無いと範囲の指定が効かない）。
    const template = await readFile(join(POC, 'zap/plan-lab.template.yaml'), 'utf8');
    assert.match(template, /includePaths:\s*\n\s*- '__TARGET_RE__'/);
});
test('能動的なツールの引数は、検証環境以外（自社・第三者・LAN・別ポート・localhost の名前）では作らない', () => {
    for (const target of [getOwnTarget(), 'https://example.com/', 'http://192.168.1.10:3000/',
        'http://127.0.0.1:8080/', 'http://localhost:3000/', 'http://127.0.0.1:3000/?q=1']) {
        for (const tool of LAB_TOOLS) {
            assert.throws(() => labToolArgs(tool, { target, ...PATHS }), /能動的|拒否|使えない文字/, `${tool} ${target}`);
        }
        assert.throws(() => zapIncludePattern(target), () => true, target);
    }
    assert.throws(() => labToolArgs('bogus', { target: LAB, ...PATHS }), /未知のツール/);
});
test('runDetailLab は検証環境以外の対象を、出力先を作る前に拒否する', async (t) => {
    const runDir = await mkdtemp(join(tmpdir(), 's7-detail-'));
    t.after(() => rm(runDir, { recursive: true, force: true }));
    for (const target of ['http://127.0.0.1:8080/', 'http://localhost:3000/', getOwnTarget(), 'https://example.com/']) {
        await assert.rejects(runDetailLab({ target, runDir, tools: ['nuclei'] }), /能動的|拒否/, target);
    }
    assert.equal(existsSync(join(runDir, 'tool-outputs')), false);
    assert.equal(existsSync(join(runDir, 'tool-logs')), false);
});
test('内部診断の Trivy キャッシュは TRIVY_CACHE_DIR を優先し、無ければ ~/.cache/trivy に解決する', () => {
    const fakeHome = resolve('/fake-home');
    const expected = join(fakeHome, '.cache', 'trivy');
    assert.equal(resolveTrivyCacheDir({ env: {}, homedir: fakeHome }), expected);
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: '' }, homedir: fakeHome }), expected);
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: '   ' }, homedir: fakeHome }), expected);
    // 相対オーバーライドは cwd 相対にせず既定へ落とす（lab ランナーと同一）。
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: 'relative/cache' }, homedir: fakeHome }), expected);
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: './cache' }, homedir: fakeHome }), expected);
    const override = resolve('/custom/trivy-cache');
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: override }, homedir: fakeHome }), override);
});
test('内部診断は旧 tools/trivy-cache を使わず、オフライン引数とキャッシュ解決を使う', async () => {
    const text = await readFile(join(POC, 'src/modes.mjs'), 'utf8');
    assert.equal(text.includes('tools/trivy-cache'), false);
    assert.match(text, /const trivyCacheDir = resolveTrivyCacheDir\(\)/);
    assert.match(text, /'--cache-dir', trivyCacheDir, '--skip-db-update', '--skip-policy-update'/);
});
function escapeRegExp(text) {
    return text.replace(/[.*+?^${}()|[\]\\$]/g, '\\$&');
}
// stage-engine.mjs の literalBindingBefore と同じ意味で、直前の const リテラル束縛を解決する。
// 再宣言・再代入・スコープ境界（{ } やテンプレート）が間にある束縛は採用しない。
function literalBindingBefore(source, name, before) {
    const escaped = escapeRegExp(name);
    let binding = null;
    for (const match of source.matchAll(new RegExp(`\\bconst\\s+${escaped}\\s*=\\s*(['"])([^'"]+)\\1;`, 'g'))) {
        if (match.index >= before)
            break;
        binding = match;
    }
    if (binding === null)
        return null;
    const between = source.slice(binding.index + binding[0].length, before);
    if (between.includes('{') || between.includes('}') || between.includes('`'))
        return null;
    if (new RegExp(`\\b(?:const|let|var)\\s+${escaped}\\b`).test(between))
        return null;
    if (new RegExp(`\\b${escaped}\\s*=(?![=>])`).test(between))
        return null;
    const literal = binding[2];
    return literal ?? null;
}
// portfolio.mjs から静的・動的 import で到達するモジュールを集める。
// 文字列指定子に加え、const リテラルに束縛された await import(<識別子>) も stage-engine.mjs と同じ意味で辿る。
async function moduleGraph(entry) {
    const files = new Set();
    const builtins = new Set();
    const queue = [entry];
    while (queue.length > 0) {
        const file = queue.shift();
        if (file === undefined)
            break;
        if (files.has(file))
            continue;
        files.add(file);
        const text = await readFile(file, 'utf8');
        // 裸の import（副作用だけの取り込み）も辿る。stage-engine.mjs の IMPORT と同じ範囲にする。
        for (const [, specifier] of text.matchAll(/(?:(?<!['"])\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"]([^'"]+)['"]/g)) {
            if (specifier === undefined)
                continue;
            if (specifier.startsWith('.'))
                queue.push(resolve(dirname(file), specifier));
            else
                builtins.add(specifier);
        }
        // const リテラルに束縛された await import(<識別子>) も辿る（stage-engine.mjs の collectModules と同じ範囲）。
        // 束縛を解決できない動的 import は閉包の外へ漏れるため、読み落とさず失敗にする。
        for (const match of text.matchAll(/\bawait\s+import\s*\(\s*([^\s])/g)) {
            const opener = match[1];
            if (opener === '"' || opener === "'")
                continue;
            const identifier = /^[A-Za-z_$][\w$]*/.exec(text.slice(match.index + match[0].length - 1))?.[0];
            const value = identifier !== undefined && identifier !== ''
                ? literalBindingBefore(text, identifier, match.index)
                : undefined;
            if (value === undefined || value === null || value === '') {
                throw new Error(`Module paths must be literal: ${relative(POC, file)}`);
            }
            if (value.startsWith('.'))
                queue.push(resolve(dirname(file), value));
            else
                builtins.add(value);
        }
    }
    return { files: [...files].map((file) => relative(POC, file)), builtins };
}
// Dockerfile の COPY から、イメージ内の配置先のパスを求める（ディレクトリの COPY は接頭辞として扱う）。
function imageContents(dockerfile) {
    const files = new Set();
    const directories = [];
    for (const line of dockerfile.split('\n').filter((row) => /^COPY\b/.test(row))) {
        const parts = line.replace(/^COPY\s+(?:--\S+\s+)*/, '').trim().split(/\s+/);
        const destination = parts.pop();
        if (destination === undefined)
            continue;
        for (const source of parts) {
            if (source.endsWith('/'))
                directories.push(destination.endsWith('/') ? destination : destination + '/');
            else
                files.add(destination.endsWith('/') ? destination + (source.split('/').at(-1) ?? '') : destination);
        }
    }
    return { files, directories };
}
const WEB_GRAPH = await moduleGraph(join(POC, 'bin/portfolio.mjs'));
const SHARED_GRAPH = await moduleGraph(join(POC, 'bin/diagnose-shared.mjs'));
const DOCKERFILE = await readFile(join(POC, 'deploy/cloud-run/Dockerfile.basic'), 'utf8');
// Dockerfile.basic の配置：bin/portfolio.mjs → /app/bin/、src/ 以下 → /app/src/ 以下。
const inImage = (file) => '/app/' + file;
test('Web 診断（portfolio.mjs）から到達するモジュールに、ツールの起動・CLI・ブラウザー自動化のコードは無く、接続は固定接続の web-passive.mjs と、詳細診断専用の web-asset-reader.mjs と、固定フィード元の web-carpathian-feed.mjs だけが行う', async () => {
    const { files, builtins } = WEB_GRAPH;
    assert.ok(files.includes('src/web-audit-routes.mjs') && files.includes('src/web-passive.mjs')
        && files.includes('src/web-audit.mjs') && files.includes('src/web-asset-reader.mjs'), '前提：Web 診断の経路を辿れている');
    for (const forbidden of ['src/modes.mjs', 'src/exec.mjs', 'src/probe.mjs', 'src/target-lock.mjs', 'bin/diagnose.mjs']) {
        assert.ok(!files.includes(forbidden), forbidden);
    }
    for (const forbidden of ['node:child_process', 'child_process', 'playwright', 'playwright-core', 'puppeteer', 'puppeteer-core']) {
        assert.ok(!builtins.has(forbidden), forbidden);
    }
    // 外へ接続できるのは、検証済みの公開 IPv4 に固定して HEAD・GET を送る web-passive.mjs と、
    // 同じ固定接続で詳細診断のときにだけ同一オリジンの JS/CSS を GET する web-asset-reader.mjs と、
    // refreshCarpathian のときだけ web-audit.mjs が動的 import し、固定の提供元オリジンへ
    // マニフェストと IP 一覧を GET する（転送追従なし・サイズ上限・sha256 照合）web-carpathian-feed.mjs の 3 点だけ。
    // web-audit-routes.mjs の fetch は、ブラウザーへ配る進捗スクリプト（文字列）の中だけなので除いて調べる。
    const connecting = [];
    for (const file of files.filter((name) => name.startsWith('src/'))) {
        const text = (await readFile(join(POC, file), 'utf8')).replace(/const progressScript = `[\s\S]*?`;/, '');
        if (/['"]node:(?:https?|tls)['"]|\bfetch\s*\(|\.connect\s*\(|createConnection\s*\(/.test(text))
            connecting.push(file);
    }
    assert.deepEqual([...connecting].sort(), ['src/web-asset-reader.mjs', 'src/web-carpathian-feed.mjs', 'src/web-passive.mjs']);
    // web-asset-reader.mjs を取り込むのは web-audit.mjs だけで、他の到達モジュールは取り込まない。
    const auditText = await readFile(join(POC, 'src/web-audit.mjs'), 'utf8');
    assert.ok(auditText.includes("from './web-asset-reader.mjs'"), 'web-audit.mjs が web-asset-reader.mjs を取り込む');
    for (const file of files.filter((name) => name.startsWith('src/') && name !== 'src/web-audit.mjs' && name !== 'src/web-asset-reader.mjs')) {
        const text = await readFile(join(POC, file), 'utf8');
        assert.ok(!/(?:\bfrom\s*|\bimport\s*\(\s*)['"]\.\/web-asset-reader\.mjs['"]/.test(text), file);
    }
    // 資産取得は詳細診断のときだけ（簡易・レガシーでは上限がすべて 0 で reader を作らない）。
    const { assetBudgetForMode } = await import('../src/web-audit.mjs');
    const off = { maxScripts: 0, maxStylesheets: 0, maxAssetBytes: 0, maxTotalBytes: 0, timeoutMs: 0 };
    assert.deepEqual(assetBudgetForMode('simple', false), off);
    assert.deepEqual(assetBudgetForMode('simple', true), off);
    assert.deepEqual(assetBudgetForMode(undefined, false), off);
    assert.deepEqual(assetBudgetForMode(undefined, true), off);
    assert.deepEqual(assetBudgetForMode('detailed', true), { maxScripts: 4, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 1024 * 1024, timeoutMs: 3000 });
    assert.deepEqual(assetBudgetForMode('detailed', false), { maxScripts: 8, maxStylesheets: 8, maxAssetBytes: 128 * 1024, maxTotalBytes: 2 * 1024 * 1024, timeoutMs: 8000 });
    assert.ok(auditText.includes('assetBudget.maxScripts > 0')
        && /pinnedAssetReader\(\s*host\s*,\s*address\s*[,)]/.test(auditText), '資産取得は上限が正のときだけ、検証済みアドレスで reader を作る');
    // 任意のホストへ広がらない: 固定 IPv4・証明書検証・HTTPS のみ・完全一致の同一オリジン・サイズ上限・転送追従なし。
    const readerText = await readFile(join(POC, 'src/web-asset-reader.mjs'), 'utf8');
    for (const pin of ['hostname: pinnedAddress', 'servername: pinnedHost', 'rejectUnauthorized: true', 'method: "GET"', 'port: 443']) {
        assert.ok(readerText.includes(pin), pin);
    }
    assert.ok(readerText.includes('checkServerIdentity(pinnedHost, certificate)'), '証明書名は固定ホスト名と照合する');
    assert.ok(readerText.includes('isPublicIPv4') && readerText.includes("from \"./nonpublic.mjs\""), '固定先は公開 IPv4 のみ（正本 nonpublic.mjs）');
    const nonpublicText = await readFile(join(POC, 'src/nonpublic.mjs'), 'utf8');
    assert.ok(nonpublicText.includes('NONPUBLIC_SUBNETS') && nonpublicText.includes('isPublicIPv4'), '非公開帯域の正本は nonpublic.mjs');
    assert.ok(readerText.includes('url.protocol !== "https:"') && readerText.includes('url.origin !== factoryOrigin'), 'HTTPS の同一オリジンしか取得しない');
    assert.ok(readerText.includes('urlRaw !== factoryOrigin + url.pathname + url.search'), 'URL はオリジンから組み立て直して照合する');
    assert.ok(readerText.includes('declared > maxBytes') && readerText.includes('total > maxBytes'), '公表サイズと実受信の両方に上限を付ける');
    assert.ok(readerText.includes('redirect not followed'), '転送は追従せず失敗にする');
    assert.ok(!/\bfetch\s*\(/.test(readerText) && !/["']node:http["']/.test(readerText), '平文 HTTP や fetch での任意 URL 取得はしない');
    // web-carpathian-feed.mjs は対象ホストへ接続せず、固定の提供元オリジンへだけ取得する。
    assert.ok(auditText.includes("if (!publicHtml && refreshCarpathian && !carpathianFeed)")
        && auditText.includes("import('./web-carpathian-feed.mjs')"), 'フィードの読込は refreshCarpathian のときだけ web-audit.mjs が行う');
    const feedText = await readFile(join(POC, 'src/web-carpathian-feed.mjs'), 'utf8');
    assert.ok(feedText.includes("const origin = 'https://api.carpathian.ai/public/threat-intel/';"), 'フィードの取得先は固定の提供元オリジンだけ');
    assert.ok(feedText.includes("redirect: 'error'") && feedText.includes('MAX_MANIFEST_BYTES') && feedText.includes('MAX_LIST_BYTES'), 'フィードは転送を追従せず、マニフェストと一覧のサイズに上限を付ける');
});
test('Cloud Run 用イメージ（Dockerfile.basic）は Web 診断の経路のモジュールだけを同梱し、診断ツールを導入しない', () => {
    const reachable = new Set(WEB_GRAPH.files.map(inImage));
    const { files, directories } = imageContents(DOCKERFILE);
    // ディレクトリ単位の COPY は中身を列挙できないため使わない（同梱物はファイル名で管理する）。
    assert.deepEqual(directories, [], 'ディレクトリ単位の COPY がある');
    const shipped = [...files].filter((path) => path.endsWith('.mjs') && !path.startsWith('/app/node_modules/'));
    // 例外はこの 1 ファイルだけ: diagnose-shared.mjs は共有イメージ内で運用者が
    // docker exec する CLI であり（deploy/cloud-run/README.md）、取り込む先は
    // portfolio.mjs・web-audit.mjs・web-report.mjs だけ。その到達範囲は Web 診断の
    // 経路と同一で（自分自身を除き部分集合）、ツール起動や能動スキャナーには届かない。
    // 届くようになったらこの例外では通らないよう、到達範囲そのものを固定する。
    assert.deepEqual(SHARED_GRAPH.files.filter((file) => file !== 'bin/diagnose-shared.mjs' && !WEB_GRAPH.files.includes(file)), [], 'diagnose-shared.mjs が Web 診断の経路の外へ到達している');
    for (const forbidden of ['src/modes.mjs', 'src/exec.mjs', 'src/probe.mjs', 'src/target-lock.mjs', 'bin/diagnose.mjs']) {
        assert.ok(!SHARED_GRAPH.files.includes(forbidden), forbidden);
    }
    for (const forbidden of ['node:child_process', 'child_process', 'playwright', 'playwright-core', 'puppeteer', 'puppeteer-core']) {
        assert.ok(!SHARED_GRAPH.builtins.has(forbidden), forbidden);
    }
    assert.deepEqual(shipped.filter((path) => !reachable.has(path) && path !== '/app/bin/diagnose-shared.mjs'), [], 'Web 診断の経路の外のモジュールを同梱している');
    // Valibot 1.6.0 (exact-pinned, zero transitive deps) is the only package
    // allowed under /app/node_modules/, and its runtime files must ship
    // whenever the closure imports it (bin/portfolio.mjs env validation).
    for (const path of [...files].filter((candidate) => candidate.startsWith('/app/node_modules/'))) {
        assert.ok(path.startsWith('/app/node_modules/valibot/'), path);
    }
    if (WEB_GRAPH.builtins.has('valibot')) {
        assert.ok(files.has('/app/node_modules/valibot/package.json'), 'valibot package.json が同梱されていない');
        assert.ok(files.has('/app/node_modules/valibot/dist/index.mjs'), 'valibot の dist が同梱されていない');
    }
    assert.doesNotMatch(DOCKERFILE, /nuclei|zap|wapiti|nikto|trivy|testssl|juice|playwright|puppeteer|chrom/i);
    assert.doesNotMatch(DOCKERFILE, /apt-get|apk add|npm (?:i|install|ci)\b|pip |curl |wget /);
});
test('portfolio.mjs と diagnose-shared.mjs の import 閉包の全モジュールが Dockerfile.basic の COPY にある', () => {
    // stage-engine.mjs の collectModules と同じ単純な読み方で到達範囲を辿る（moduleGraph は from・import・import() の文字列指定子と、const リテラルに束縛された await import(<識別子>) を読む）。
    const closure = [...new Set([...WEB_GRAPH.files, ...SHARED_GRAPH.files])].sort();
    assert.ok(closure.includes('bin/portfolio.mjs') && closure.includes('bin/diagnose-shared.mjs'), '前提：両エントリーポイントを辿れている');
    assert.ok(closure.includes('src/web-mode-projection.mjs'), '前提：web-mode-projection.mjs が閉包にある');
    assert.deepEqual(closure.filter((file) => !/^(?:bin|src)\/.*\.mjs$/.test(file)), [], '閉包に bin/・src/ 外の .mjs でないファイルがある');
    const { files, directories } = imageContents(DOCKERFILE);
    const covered = (file) => {
        const inImagePath = inImage(file);
        return files.has(inImagePath) || directories.some((directory) => inImagePath.startsWith(directory));
    };
    assert.deepEqual(closure.filter((file) => !covered(file)), [], 'Dockerfile.basic の COPY に無い閉包モジュールがある（イメージ内でモジュールが見つからない）');
});
// moduleGraph は文字列指定子と const リテラル束縛の await import(<識別子>) だけを辿るため、計算指定子の import は静的閉包に現れない。
// portfolio.mjs の importOfflineModes はその唯一の許容例外として固定する：
// 計算指定子の import が1件だけであること、指定子が modes.mjs の URL から組まれること、
// 呼び出しが PORTFOLIO_OFFLINE_REVOCATION=1 のゲート配下の1件だけであること。
test('portfolio.mjs の計算指定子の import は importOfflineModes の1件だけで、PORTFOLIO_OFFLINE_REVOCATION のゲート配下にある', async () => {
    const text = await readFile(join(POC, 'bin/portfolio.mjs'), 'utf8');
    assert.ok(!WEB_GRAPH.files.includes('src/modes.mjs'), '前提：modes.mjs は静的閉包に無い');
    const computed = [...text.matchAll(/\bimport\s*\(\s*(?!['"])/g)];
    assert.equal(computed.length, 1, '計算指定子の import は1件だけ（許容例外）');
    assert.equal([...text.matchAll(/async function importOfflineModes\(\)/g)].length, 1, '定義は1件だけ');
    assert.ok(text.includes("const specifier = new URL('../src/modes.mjs', import.meta.url).href;"), '指定子は modes.mjs の URL から組まれる');
    assert.ok(text.includes('return import(specifier);'), '計算指定子で取り込むのは importOfflineModes だけ');
    assert.ok(!/(?:\bfrom\s*|\bimport\s*\(\s*)['"][^'"]*modes\.mjs['"]/.test(text), 'modes.mjs への文字列指定子の import は無い');
    assert.ok(text.includes("env.PORTFOLIO_OFFLINE_REVOCATION === '1'"), 'オプトインのゲートがある');
    assert.equal([...text.matchAll(/await buildOfflineRevocationLoader\(env\)/g)].length, 1, 'loader の構築（＝importOfflineModes の呼び出し）はゲート配下の1件だけ');
});
