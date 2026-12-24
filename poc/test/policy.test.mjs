import { getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyTarget, assertModeAllowed, lintProspectText, BANNED_PHRASES, REPORT_DISCLAIMER, } from '../src/policy.mjs';
import * as policy from '../src/policy.mjs';
test('自社ドメインは own と判定する（www を含む）', () => {
    assert.equal(classifyTarget(getOwnTarget()).kind, 'own');
    assert.equal(classifyTarget('https://www.example.test/').kind, 'own');
});
test('検証環境（loopback）は lab と判定する', () => {
    assert.equal(classifyTarget('http://127.0.0.1:3000/').kind, 'lab');
    assert.equal(classifyTarget('http://localhost:3000').kind, 'lab');
});
test('第三者ドメインは refused と判定し、理由を返す', () => {
    const t = classifyTarget('https://example.com/');
    assert.equal(t.kind, 'refused');
    assert.match(t.reason, /許可されていない/);
});
test('似た名前、LAN の IP、解釈できない入力、http 以外の scheme は拒否する', () => {
    assert.equal(classifyTarget('https://example.test.evil.example/').kind, 'refused');
    assert.equal(classifyTarget('https://xexample.test/').kind, 'refused');
    assert.equal(classifyTarget('http://192.168.1.10:3000/').kind, 'refused');
    assert.equal(classifyTarget('not a url').kind, 'refused');
    assert.equal(classifyTarget('ftp://example.test/').kind, 'refused');
});
test('能動的な detail は自社ドメインに対して拒否する（本番は別途承認）', () => {
    assert.throws(() => { assertModeAllowed('detail', classifyTarget(getOwnTarget())); }, /能動的/);
});
test('simple と tls は自社だけ許可し、検証環境と第三者は拒否する', () => {
    assert.doesNotThrow(() => { assertModeAllowed('simple', classifyTarget(getOwnTarget())); });
    assert.doesNotThrow(() => { assertModeAllowed('tls', classifyTarget(getOwnTarget())); });
    assert.throws(() => { assertModeAllowed('simple', classifyTarget('http://127.0.0.1:3000/')); });
    assert.throws(() => { assertModeAllowed('tls', classifyTarget('https://example.com/')); });
});
test('detail は検証環境（loopback）だけ許可する', () => {
    assert.doesNotThrow(() => { assertModeAllowed('detail', classifyTarget('http://127.0.0.1:3000/')); });
    assert.throws(() => { assertModeAllowed('detail', classifyTarget('https://example.com/')); });
});
test('未知のモードと refused の対象は拒否する', () => {
    assert.throws(() => { assertModeAllowed('unknown', classifyTarget(getOwnTarget())); });
    assert.throws(() => { assertModeAllowed('simple', classifyTarget('https://example.com/')); }, /拒否/);
});
test('見込み向け文章から禁止語・点数・CVSS・等級の記号を検出する', () => {
    const issues = lintProspectText('この設定は危険です。CVSS 7.5 です。総合 B 等級。');
    assert.ok(issues.length >= 3, `検出数: ${String(issues.length)}`);
});
test('問題のない見込み向け文章は検出0件', () => {
    assert.deepEqual(lintProspectText('設定を確認しました。要確認の項目があります。'), []);
});
test('禁止語の一覧に規定の語が含まれる', () => {
    for (const w of ['脆弱性がある', '危険', '攻撃されやすい']) {
        assert.ok(BANNED_PHRASES.includes(w), w);
    }
});
test('ホスト名は大文字小文字を区別せず判定する（自社の大文字表記は own、第三者は refused）', () => {
    assert.equal(classifyTarget('https://EXAMPLE.TEST/').kind, 'own');
    assert.equal(classifyTarget('https://Www.Example.Test/').kind, 'own');
    assert.equal(classifyTarget('https://EXAMPLE.com/').kind, 'refused');
    assert.equal(classifyTarget('HTTP://LOCALHOST:3000/').kind, 'lab');
});
test('末尾にドットが付いたホスト名は拒否する（FQDN の別表記として扱わない）', () => {
    assert.equal(classifyTarget('https://example.test./').kind, 'refused');
    assert.equal(classifyTarget('http://localhost./').kind, 'refused');
});
test('IPv6 の loopback（[::1]、IPv4 射影の 127.0.0.1）は検証環境として扱わず拒否する', () => {
    assert.equal(classifyTarget('http://[::1]:3000/').kind, 'refused');
    assert.equal(classifyTarget('http://[::ffff:127.0.0.1]:3000/').kind, 'refused');
});
test('認証情報（ユーザー名・パスワード）を含む URL は、ホストが正しくても拒否し、値を結果に残さない', () => {
    const withPassword = classifyTarget('https://user:secret@example.test/');
    assert.equal(withPassword.kind, 'refused');
    assert.match(withPassword.reason, /認証情報/);
    assert.doesNotMatch(JSON.stringify(withPassword), /secret/);
    assert.equal(classifyTarget('https://user@example.test/').kind, 'refused');
    assert.equal(classifyTarget('http://user@127.0.0.1:3000/').kind, 'refused');
});
test('自社は既定のポート（http:80、https:443）だけを扱い、別のポートは拒否する', () => {
    assert.equal(classifyTarget('https://example.test:443/').kind, 'own');
    assert.equal(classifyTarget('http://example.test:80/').kind, 'own');
    assert.equal(classifyTarget('https://example.test:8443/').kind, 'refused');
    assert.equal(classifyTarget('https://example.test:80/').kind, 'refused');
    assert.match(classifyTarget('https://example.test:8443/').reason, /既定のポート/);
});
test('loopback の分類（lab）はポートを限定しない。能動的診断の可否は assertModeAllowed で別に絞る', () => {
    assert.equal(classifyTarget('http://127.0.0.1:8080/').kind, 'lab');
});
test('能動的な detail は検証環境 http://127.0.0.1:3000 だけ許可し、別のポート・localhost・https・IPv6 は拒否する', () => {
    assert.equal(policy.LAB_ORIGIN, 'http://127.0.0.1:3000');
    assert.doesNotThrow(() => { assertModeAllowed('detail', classifyTarget('http://127.0.0.1:3000')); });
    // loopback と分類される（lab）が、検証環境の待ち受けとは一致しない入力。
    for (const input of [
        'http://127.0.0.1:8080/', 'http://127.0.0.1:30001/', 'http://127.0.0.1/', 'http://localhost:3000/',
        'https://127.0.0.1:3000/',
    ]) {
        assert.equal(classifyTarget(input).kind, 'lab', input);
        assert.throws(() => { assertModeAllowed('detail', classifyTarget(input)); }, /能動的な診断の対象は検証環境 http:\/\/127\.0\.0\.1:3000\//, input);
    }
    // loopback 以外として分類で拒否される入力。
    for (const input of ['http://127.0.0.2:3000/', 'http://[::1]:3000/', 'http://0.0.0.0:3000/']) {
        assert.throws(() => { assertModeAllowed('detail', classifyTarget(input)); }, /拒否/, input);
    }
    // 分類の結果を差し替えても、host・port・scheme の完全一致を要求する（kind だけを見ない）。
    assert.throws(() => { assertModeAllowed('detail', { kind: 'lab', protocol: 'http:', host: 'localhost', port: '3000', reason: '検証環境（loopback）' }); }, /127\.0\.0\.1:3000/);
});
test('キリル文字などで自社名を装ったホストは拒否する', () => {
    assert.equal(classifyTarget('https://аigent-ace.com/').kind, 'refused');
});
test('redactUrl は認証情報を取り除いて表示用の URL を返し、解釈できない入力は内容を出さない', () => {
    assert.equal(policy.redactUrl('https://user:secret@example.test/x?y=1'), 'https://example.test/x');
    assert.doesNotMatch(policy.redactUrl('https://user:secret@bad host/'), /secret/);
});
test('見込み向け文章の検査は、空白・ゼロ幅文字・全角による回避を検出する', () => {
    assert.ok(lintProspectText('この設定は危 険です。').length > 0);
    assert.ok(lintProspectText('この設定は危​険です。').length > 0);
    assert.ok(lintProspectText('ＣＶＳＳ の値は高いです。').length > 0);
});
test('見込み向け文章の検査は KEV への言及も検出する', () => {
    assert.ok(lintProspectText('KEV に掲載されています。').some((issue) => /KEV/.test(issue)));
    assert.ok(lintProspectText('Known Exploited Vulnerabilities の対象です。').length > 0);
});
// ユーザー名なしでパスワードだけの URL（https://:secret@...）も拒否する。
// ユーザー名・パスワードの各条件を単独でも効かせるための固定ケース。
test('パスワードだけの認証情報付き URL も拒否し、値を残さず、モード判定でも拒否する', () => {
    for (const input of ['https://:secret@example.test/', 'https://:secret@www.example.test/', 'http://:secret@127.0.0.1:3000/']) {
        const t = classifyTarget(input);
        assert.equal(t.kind, 'refused', input);
        assert.equal(t.reason, '認証情報を含む URL は扱いません', input);
        assert.doesNotMatch(JSON.stringify(t), /secret/, input);
        assert.throws(() => { assertModeAllowed('simple', t); }, /拒否/, input);
    }
});
// detail の kind 検査は、座標（protocol/host/port）だけが lab の対象でも
// kind が lab でなければ拒否する（座標一致だけでは許可しない）。
test('detail は lab 以外の種別を専用の理由で拒否する（座標が一致する自己申告でも許可しない）', () => {
    assert.throws(() => { assertModeAllowed('detail', classifyTarget(getOwnTarget())); }, /自社の本番への能動的診断は別途承認が必要です/);
    assert.throws(() => { assertModeAllowed('detail', { kind: 'own', protocol: 'http:', host: '127.0.0.1', port: '3000', reason: '自己申告' }); }, /検証環境（loopback）だけで実行します/);
    // refused は座標を見る前に最上位の層で拒否される（detail でも同じ）。
    assert.throws(() => { assertModeAllowed('detail', classifyTarget('https://example.com/')); }, /対象を拒否しました/);
});
test('simple の種別不一致の理由にはモード名が入る。http 以外の scheme の理由も固定する', () => {
    assert.throws(() => { assertModeAllowed('simple', classifyTarget('http://127.0.0.1:3000/')); }, /モード simple は自社ドメインだけ許可します/);
    assert.equal(classifyTarget('ftp://example.test/').reason, 'http と https 以外は扱いません');
});
// T-043: 言い換え形（語幹・安全と保証の近接・点数の言い換え）を検出する。
test('禁止語検査は言い換え形（完全に安全／絶対に安全／安全性を保証します／問題ありません／スコア・評価の数値）を検出する', () => {
    for (const text of [
        'このサイトは完全に安全です。',
        '絶対に安全です。',
        '安全性を保証します。',
        '安全を保証します。',
        '問題ありません。',
        'スコアは85です。',
        '評価は85/100です。',
        'この設定は脆弱です。',
        'リスクが高い状態です。',
        '放置すれば問題になります。',
        '法令に準拠しています。',
    ]) {
        assert.ok(lintProspectText(text).length > 0, text);
    }
});
// T-043: 否定文と正本免責文は誤検知しない（文境界）。
test('禁止語検査は否定文と正本免責文を誤検知しない', () => {
    for (const text of [
        '危険であると断定できません。',
        '脆弱性と断定できません。',
        '安全性を保証するものではありません。',
        '安全とも設定なしとも判定していません。',
        REPORT_DISCLAIMER,
        `設定を確認しました。${REPORT_DISCLAIMER}`,
    ]) {
        assert.deepEqual(lintProspectText(text), [], text);
    }
    // 別文の断定は否定文があっても検出される。
    assert.ok(lintProspectText('危険であると断定できません。この設定は完全に安全です。').length > 0);
});
// 再監査是正: 等級記号の後に句読点・括弧が続く形も検出する（結果はS。 / 結果は(S)です）。
test('等級記号の句読点・括弧付き言い換えを検出する', () => {
    for (const text of ['結果はS。', '結果は(S)です', '結果はS級でした']) {
        assert.ok(lintProspectText(text).some((issue) => issue.includes('等級')), text);
    }
    // 技術用語の単独英字は従来どおり検出しない。
    assert.deepEqual(lintProspectText('DNSのAレコードを確認しました。'), []);
    // DNSレコード名+型の末尾「A」は等級ではない（本番レポートでの誤検知是正）。
    assert.deepEqual(lintProspectText('aigent-ace.com. A'), []);
    // 末尾の等級記号は日本語の助詞・コロン直後なら検出する。
    assert.ok(lintProspectText('結果はS').some((issue) => issue.includes('等級')));
});
// 再監査是正: 否定は節ごとに判定する（別節の断定が節末の否定に紛れない）。
test('同一文でも別節の断定は否定に紛れて消えない', () => {
    assert.ok(lintProspectText('脆弱な設定であり、安全性を保証するものではありません。').length > 0);
    assert.deepEqual(lintProspectText('危険であると断定できません。'), []);
});
