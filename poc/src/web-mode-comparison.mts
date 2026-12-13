export const MODE_COMPARISON_ROWS: [string, string, string][] = [
  ['HTTPセキュリティヘッダー', '○', '○'],
  ['CMS・ソフトウェア検出', '基本', '詳細'],
  ['DNS・メール認証', '基本', '詳細'],
  ['CVE・KEV・EOL', '基本', '詳細'],
  ['ブラックリスト', '○', '○'],
  ['SSL/TLS', '基本', '詳細'],
  ['暗号スイート検査', '―', '○'],
  ['証明書チェーン検証', '基本', '詳細'],
  ['OCSP・CRL失効確認', '―', '○'],
  ['Playwright隔離再生', '―', '○'],
  ['JavaScript詳細解析', '―', '○'],
  ['Cookie詳細解析', '―', '○'],
  ['Mixed Content詳細解析', '―', '○'],
  ['PDFレポート', '簡易版', '詳細版'],
];

export const MODE_COMPARISON_NOTE: string = '表は運営元サイトで使える確認範囲です。暗号方式は接続で選ばれたもの、失効状態は有効な証拠を得た証明書を確認します。';

export const PUBLIC_MODE_COMPARISON_ROWS: [string, string, string][] = [
  ['HTTPセキュリティヘッダー', '基本', '追加ヘッダー'],
  ['CMS・ソフトウェア検出', '公開情報の手がかり', '公開情報の手がかり'],
  ['DNS・メール認証', '基本', '公開DNS・メール認証'],
  ['CVE・KEV・EOL', '版と資料に応じて照合', '版と資料に応じて照合'],
  ['ブラックリスト', '公開データと照合', '公開データと照合'],
  ['SSL/TLS・証明書', '通常のHTTPS接続', '証明書の追加情報'],
  ['OCSP・CRL失効確認', '―', '有効な証拠がある場合'],
  ['JavaScriptライブラリ', 'HTMLの参照', 'HTMLの参照'],
  ['Cookie属性', '公開応答', '公開応答'],
  ['Mixed Content', 'HTMLの静的参照', '追加の静的参照'],
  ['Playwright隔離再生', '対象外', '対象外'],
  ['PDFレポート', '簡易版', '詳細版'],
];

export const PUBLIC_MODE_COMPARISON_NOTE: string = '公開ルートのHTTPS応答と公開DNSを確認します。参照先のファイルは追加取得しません。隔離ブラウザー再生は運営元サイトに限ります。';
