# CISA KEV license — sourcing check (read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date accessed: 2026-12-13 (fetch observed 2026-12-13T11:52Z / 20:52 JST)
Status: Fetch succeeded (HTTP 200 on all URLs below). No blocker.
Scope of this check: sourcing evidence only. **No license file was created in the repo.**
Vendoring `LICENSE-CISA-KEV.txt` awaits explicit user approval (see §5).

## 1. Official catalog page and its License link

- Catalog page: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  (HTTP 200, `text/html; charset=utf-8`, 283830 bytes fetched via web fetch tool)
- On that page, directly under the KEV format list, CISA links the license
  (verbatim link lines as fetched):

> The KEV catalog is also available in these formats:
> [CSV](https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv)[JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) [Print View](https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print)
> [JSON Schema](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json) (updated 09-02-2026)
> [License](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt "License")

So the canonical KEV license file linked from the official catalog page is:

- **https://www.cisa.gov/sites/default/files/licenses/kev/license.txt**
  (HTTP 200, `text/plain; charset=UTF-8`, 7592 bytes fetched)

The JSON feed itself is linked from the same page as
`/sites/default/files/feeds/known_exploited_vulnerabilities.json`
(absolute: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json),
which is the `sourceUrl` recorded in `poc/data/kev/SOURCE.json`.

## 2. Verbatim license stanza for the KEV database / JSON feed

First paragraph of https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
(verbatim, fetched 2026-12-13):

> The KEV database is distributed under the Creative Commons 0 1.0 License. You may use this data in any legal manner but note that information provided at any 3rd party links included in the KEV database are bound by the policies and licenses of those 3rd party websites. Use of the information does not authorize you to use the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS.

The remainder of that file is the standard Creative Commons Legal Code for
"CC0 1.0 Universal" (Statement of Purpose, §§1–4, Limitations and Disclaimers;
Affirmer offers the Work "as-is" with no warranties; no trademark or patent
rights are waived/licensed by CC0).

Reading of the stanza:

- License: **CC0 1.0** ("Creative Commons 0 1.0 License").
- Permission: "You may use this data in any legal manner" — no
  non-commercial or attribution restriction is stated in this stanza.
- Caveat 1 (third-party links): information at 3rd-party links included in
  the KEV database remains bound by those sites' own policies/licenses.
- Caveat 2 (logo/seal/endorsement): use does not authorize the CISA Logo or
  DHS Seal, and must not be interpreted as endorsement by CISA or DHS.

## 3. Corroboration: official GitHub mirror carries the identical lead paragraph

- https://raw.githubusercontent.com/cisagov/kev-data/develop/LICENSE
  (HTTP 200, `text/plain; charset=utf-8`, 7469 bytes fetched, 2026-12-13)
- Blob page cited in SOURCE.json:
  https://github.com/cisagov/kev-data/blob/develop/LICENSE (HTTP 200)

The first paragraph fetched from the raw GitHub file is character-identical
to the first paragraph of the cisa.gov `license.txt` above (both begin
"The KEV database is distributed under the Creative Commons 0 1.0 License…"
and continue with the same 3rd-party-links and CISA Logo/DHS Seal sentences),
and both files continue with the same "Creative Commons Legal Code /
CC0 1.0 Universal" text. A full byte-for-byte diff of a vendored copy was
**not** performed in this read-only check; only the fetched lead paragraph
was compared directly.

General CISA Terms of Use (https://www.cisa.gov/terms-use, fetched 2026-12-13)
were also checked: that page contains no CC0/KEV-license stanza (no
"Creative Commons" / "CC0" match in the fetched text). The KEV-specific
`license.txt` in §1–§2 is therefore the operative license statement for the
KEV JSON feed, not the general Terms page.

## 4. Check of existing claim in `poc/data/kev/SOURCE.json`

Verbatim claim (lines 13–16 of `poc/data/kev/SOURCE.json`):

```json
"license": "CC0 1.0（CISA 公式ミラーの LICENSE を 2026-12-13 JST 確認）。CISA ロゴ・DHS 紋章は使わず、推奨と解釈される表示をしない。第三者リンク先には各サイトの条件が適用される",
"licenseUrl": "https://github.com/cisagov/kev-data/blob/develop/LICENSE",
"mirrorUrl": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
"mirrorVerified": "2026-12-13 JST：公式ミラーから取得した JSON と本ファイルはバイト単位で一致",
```

Assessment against §§1–3:

- **Accurate in substance.** "CC0 1.0", the no-CISA-logo/DHS-seal +
  no-endorsement-implication point, and the third-party-links caveat all
  match the official stanza in §2.
- **One sourcing refinement:** `licenseUrl` points to the GitHub mirror
  (cisagov/kev-data), not to the canonical cisa.gov file that the official
  catalog page actually links
  (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt).
  Content of the lead paragraph is identical (§3), so this is a provenance
  preference, not a substantive error. If a license file is vendored, the
  cisa.gov `license.txt` is the stronger primary source, with the GitHub
  raw file as corroboration.
- **Not a license restriction:** `SOURCE.json` line 18 (`"use": "内部用の報告にだけ表示する（RESUME.md の承認範囲）。…"`)
  is a project self-restriction from RESUME.md approval scope. It is not
  imposed by the CC0 stanza in §2, which permits use "in any legal manner".
  The two should not be conflated in downstream license wording.

`poc/data/kev/` currently contains only `known_exploited_vulnerabilities.json`
and `SOURCE.json` — no vendored license text file exists there yet.

## 5. Decision requested from user (no file created yet)

Approve vendoring the official text as `LICENSE-CISA-KEV.txt` from the
canonical source, verbatim:

- Source URL: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
- Accessed: 2026-12-13
- Accompanying change recommended at the same time: point
  `poc/data/kev/SOURCE.json` `licenseUrl` at the cisa.gov URL (keep the
  GitHub mirror URL as secondary corroboration), or record both URLs.

Until that approval is given, this file (`KEV-LICENSE-SOURCE.md`) is the
only artifact of this check and no `LICENSE-CISA-KEV.txt` exists in the repo.
