# Review an offline two-host file save

Use `field-study` for an observed client-to-server session with an independent action diary. The examples below use placeholders. They provide no VANTAGE measurements.

Follow [install and test](cli.md#install-and-test) from a repository checkout. After setup the study runs offline using local files and the bundled synthetic demo. Build the dashboard only if you want the browser view. Keep sanitized inputs under `cases/` and private reports under `runs/`.

## Prepare the evidence

Add these top-level fields to a [standard case manifest](inputs.md#manifest) with its own `case_id`, `title` and `evidence` array. Set the declarations to true only when you can attest to them. For a synthetic case or two roles on one machine, use [experiment](cli.md#run-the-complete-synthetic-experiment) instead.

```json
{
  "kind": "local",
  "evidence_mode": "observed",
  "distinct_hosts": true,
  "hosts": {
    "client": {"alias": "DESK", "time_zone": "+05:30"},
    "server": {"alias": "SHARE", "time_zone": "UTC"}
  },
  "diary": {"independent": true, "recorder": "OBS-01", "sha256": "<lowercase diary SHA-256>"},
  "unavailable": [{"host": "DESK", "source": "memory", "reason": "No snapshot collected"}]
}
```

Use distinct client and server aliases. Host and recorder aliases begin with an ASCII letter and allow letters, digits, hyphens and underscores, up to 64 characters. The recorder must differ from every evidence collector, ignoring case. Specify each host's time zone at capture as `UTC` or a signed offset through `±14:00`. Event timestamps still need their own zones.

Include client Windows and server disk exports with at least one accepted observation each. Each evidence item must name a declared host, a collector, and an explicit clock correction and acquisition window. This fragment belongs inside one evidence item.

```json
{
  "host": "SHARE",
  "source": "disk",
  "collector": "EXPORT-02",
  "clock_offset_ms": -1000,
  "collection_window": {"start": "2026-04-06T08:09:00Z", "end": "2026-04-06T08:10:00Z"}
}
```

Use zero for a known zero correction. The example subtracts one second from the server clock. Records may predate collection. For correlation, use the same object identifier and reciprocal `details.peer` aliases in [save requests and completed writes](inputs.md#canonical-observations). Declare known collection gaps under `unavailable`. Reports distinguish missing exports, rejected or empty inputs, and deliberate source omissions.

## Keep labels separate

Use a separately recorded CSV with unique action IDs and at least one `file_save` from client to server. An illustrative row follows.

```csv
action_id,action,host,peer,object,utc
A01,file_save,DESK,SHARE,sample.txt,2026-04-06T08:00:03Z
```

For interval labels, add an inclusive `end_utc` for every row. Exact-second recovery is then unmeasured. Keep the diary outside the evidence list. The recorder can provide its digest without revealing the rows to the analyst. Use PowerShell to obtain lowercase hashes and byte counts for the manifest.

```powershell
$caseDir = '.\cases\session-01'
$truth = "$caseDir\actions.csv"
foreach ($file in "$caseDir\windows.jsonl", "$caseDir\disk.jsonl", $truth) {
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = (Get-Item -LiteralPath $file).Length
    Write-Output "$file  $size  $hash"
}
```

## Run and review

Choose a fresh output directory. REVENANT freezes both full runs and every source omission before reading either diary. Hashes detect byte changes and exact reuse. They cannot establish physical host separation, independent recording, or whether an analyst saw labels before choosing rules.

```powershell
$rv = '.\.venv\Scripts\revenant.exe'
$out = '.\runs\session-01'
& $rv field-study --case "$caseDir\manifest.json" --truth $truth --out $out
Get-Content -Encoding UTF8 -LiteralPath "$out\comparison.md"
& $rv verify --run "$out\field\full"
& $rv review --run "$out\field\full" --truth $truth --out "$out\second-review.md"
& $rv serve --run "$out\field\full" --port 8780
```

Open [Evaluation](http://127.0.0.1:8780/#workspace?view=Evaluation) and stop the server with Ctrl+C. Inspect `field/review.md` and `control/review.md` alongside the separate metrics in `results.json`. Each `without-<source>` run shows what changes when that source is withheld. The extra review rechecks the full score against the diary. Omission comparisons come from the saved evaluation.

## Experimental analyst mapping

Optionally append `--mapping .\cases\session-01\mapping.json` to `run`, `experiment` or `field-study` with a fresh output path. Write and freeze the mapping independently before seeing any reference labels. The field study applies it only to the supplied case and its omissions. The following dummy `T0000` rule exercises the format only.

```json
{
  "version": "mapping-1",
  "rules": [{
    "id": "example-1", "action": "file_save", "rule_version": "1.0", "object": "sample.txt",
    "observations": [{"source": "windows", "kind": "save_request"}, {"source": "disk", "kind": "file_write"}],
    "technique": "T0000", "rationale": "Synthetic format example only."
  }]
}
```

Only resolved, conflict-free findings can match. The action, rule version, object and set of cited observation types must agree exactly. Analysts own the interpretation. The run manifest stores the mapping and its canonical JSON fingerprint in the configuration. `verify` checks the fingerprints and rechecks assignments against citations.

Use the optional diary column `technique` for independently labeled actions. Coverage counts distinct reference techniques supported by a matching, cited finding. **N/A** means no technique labels were supplied. **0%** means labels were supplied but none were supported. A mapping alone provides no independent validation.
