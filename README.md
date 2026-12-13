# Constellation Verifier

An offline command-line tool for auditors reviewing Constellation Flight Recorder logs and signed evidence exports. Run it on a copy of the evidence, using checkpoints and a public key you obtained separately. No Constellation installation, account, or network connection is required.

Use it when you receive evidence from an operations team, investigate a disputed decision, or prepare audit workpapers. It helps you answer three questions.

- **Does the history hold together?** The verifier recalculates each record's digest and checks its link to the preceding record.
- **Does it match an independent record?** A checkpoint (also called an anchor) is a saved digest at a particular sequence number. Comparing it with the log lets you check how far the independently retained evidence reaches.
- **Does the signature match the expected key?** For a signed package, the verifier checks the signature against the public key you trust for the expected signer.

A verified log can contain a denied action. The verdict describes the integrity of the evidence. The individual events describe what the system recorded.

**Companion paper.** Thomas Underhill, [*A reproducible decision chain and the limits of verification*](https://doi.org/10.5281/zenodo.25167447), Zenodo, December 13, 2026. Section 4.5 shows how to reproduce the verifier’s three verdicts using the paper’s four-record example. Section 6.4 explains what a matching digest can establish. The optional banking walkthrough below uses a different set of synthetic records.

[Install](#installation) · [Verify your own evidence](#verify-your-own-evidence) · [Interpret results](#interpret-the-result) · [Optional example with fictional bank records](#optional-example-of-a-fictional-bank-audit)

## Installation

Download the archive for your platform from [Releases](https://github.com/paralux-ai/constellation-verifier/releases), check its SHA-256 against the published checksums, and extract it. Alternatively, build from this directory with Go 1.23 or later. The verifier uses the Go standard library only.

```sh
GOPROXY=off GOWORK=off go build -trimpath -o constellation-verifier .
```

**Installation is complete** once you have extracted the download or built the executable. You can now [verify your own evidence](#verify-your-own-evidence).

**Want to try it first?** Every release archive includes an [optional fictional bank audit](#optional-example-of-a-fictional-bank-audit) with synthetic evidence. After extracting the archive, you can complete the exercise offline without a Constellation installation, an account, customer data, or additional downloads.

## Verify your own evidence

1. Obtain a consistent, read-only snapshot of a single chain, starting at genesis. A Flight Recorder snapshot uses `log.jsonl`. Do not inspect files being actively written.
2. Ask an independent custodian for the latest applicable checkpoint and confirm the expected chain, coverage period, and record count. Use one or more v1 anchor lines for that same chain. A checkpoint supplied by the party producing the log alone cannot establish independent custody. An old but matching checkpoint cannot prove that newer records never existed.
3. For a signed package, obtain the expected export key ID and the corresponding Ed25519 public key in PKIX PEM format from your trusted signer roster. Never supply a private key. The key ID selects an expected signer. Cryptographic verification uses the pinned public key.
4. Choose one of the commands below. Replace the paths and signer ID with your own values. Retain the report, original inputs, trust source references, and tool version. If checks fail, preserve the evidence and ask the custodian to reconcile it. This program never repairs or rewrites a log.

Run these commands from the directory containing the executable. On Windows, use `.\constellation-verifier.exe` and put each command on one line without the trailing backslashes.

### Raw Flight Recorder log

```sh
./constellation-verifier log -file /path/to/log.jsonl \
  -anchors /path/to/independent/anchors.txt
```

### Signed evidence package

```sh
./constellation-verifier package -dir /path/to/export \
  -key /path/to/trusted/signer.pem -key-id YOUR_SIGNER_ID \
  -anchors /path/to/independent/anchors.txt
```

### Choose a report format

Omit `-format` for terminal output. Use `-format html` for a human-readable workpaper or `-format json` for automated checks. Both commands support all three formats. Capture the exit code immediately, even if a report was written.

Reports include the UTC check time, verifier version, scope, verdict, counts, and last matching digest when available. Write reports outside the input directory. Never redirect output over an input file.

## Interpret the result

| Exit | Result | Meaning |
|---|---|---|
| 0 | verified | A contiguous chain recomputes from genesis and matches all supplied checkpoints, including the last record. Package mode also verifies the signature and signed streams. |
| 1 | broken | The supplied evidence contradicts a required check. Examples include a modified record, a missing tail relative to an anchor, or a signature that fails with the supplied key. Check the trust inputs before drawing conclusions about cause. |
| 7 | unverifiable | A required trust input is missing, coverage is incomplete, a format is unsupported, or evidence cannot be read unambiguously. A valid signature alone cannot produce a verified verdict. |
| 2 | command error | Check the arguments and output destination. |

An independent anchor is a checkpoint retained outside the log producer's control. The verifier compares the supplied bytes. It cannot establish who controlled the inputs, whether an event should have been recorded, whether the actor was authorized, or whether the organization complies with a standard.

## Supported inputs

- One UTF-8 `constellation.audit.v1` JSON object per line, including the final newline. Maximum 1 MiB per line. Records start at sequence one. The verifier checks genesis, sequence, previous digest, SHA-256 record digest, derived event ID, and chain identity. Raw logs are checked by field value. Signed record streams additionally require canonical wire encoding. Timestamp spelling is significant. Sequence and digest linkage establish record order. The clock readings themselves are not independently validated.
- A separate file of `constellation-audit-anchor/1` lines for a single chain, up to 8 MiB. Blank lines and lines starting with `#` are ignored. Witness sets and v2 anchors are unsupported.
- Complete, unredacted `constellation.activity-export.v1` directories with canonical `manifest.json`, `signature.json`, `verification.json`, `records.ndjson`, and optional `witness.txt`. The native exporter may also include a local `status.json` sidecar. This file is excluded from verification. No receiver or delivery claims are verified. Other extra files are refused. Maximum combined size 100 MiB. The public key file is limited to 16 KiB and the witness to 4 KiB. An embedded witness can corroborate the signed summary but cannot substitute for the external checkpoint.
- Results describe the independent check performed now. A separately held final checkpoint may establish coverage that the original exporter lacked. The exporter's historical assessment remains in the signed summary.

For a real audit, request a complete copy of the original Flight Recorder log or a supported signed evidence package. The verifier needs the full sequence of linked records to check integrity. Screenshots, redacted excerpts, database dumps, and unrelated JSON files cannot substitute for that evidence.

---

## Optional example of a fictional bank audit

> **Practice only.** This optional exercise uses fictional transactions. The `examples/` folder contains a signed export, an altered copy of the log, a demonstration public key, and checkpoints covering either all or part of the log. No customer records or private signing keys are included.
>
> Two checks deliberately return different warnings. The altered log produces **BROKEN**. The incomplete checkpoint produces **UNVERIFIABLE**. Both are expected results.

In this fictional scenario, a bank's internal audit team is checking whether its accounts payable workflow recorded a payment attempt while an invoice was still awaiting review. Two copies of the log give different reasons for the decision. **Which copy can the auditor rely on, and what does it actually show?**

Use the synthetic files bundled with the tool. Run the commands individually from the extracted directory or repository root in a macOS or Linux shell. On Windows, use `.\constellation-verifier.exe` in PowerShell and put each command on one line without the trailing backslashes. Use `$LASTEXITCODE` in place of `echo $?` in PowerShell. The two negative examples intentionally return nonzero exit codes.

### 1. Identify the evidence and the trust inputs

The exercise covers four records from January 15, 2026. Keep the complete chain together, even if you only care about one invoice. Filtering the log before verification would remove links needed for the check.

| Input | Role in this exercise | Source in a real audit |
|---|---|---|
| `examples/export/` | Signed package containing the recorded events | Evidence export from the system under review |
| `examples/trust/signer.pem` and key ID `example` | Identify the expected export signer and check the signature | Approved signer roster maintained separately from the export |
| `examples/trust/anchors.txt` | Checkpoint covering the fourth and final record | Independent custodian who retained the expected chain digest at the audit cutoff |

The example files travel together for practice. They cannot establish independent custody. Never use the example key or checkpoints to assess real evidence.

### 2. Verify the signed export and save a report

Run this in a writable directory containing the examples. Choose a fresh report filename so you preserve any earlier report.

```sh
./constellation-verifier package -dir examples/export \
  -key examples/trust/signer.pem -key-id example \
  -anchors examples/trust/anchors.txt -format html > review.html
echo $?
```

Expect exit code **0**. Open `review.html` locally. Look for **Verified**, four records checked, and **Last matching independent anchor** at sequence 4. The signature checks the signed package against the expected key. The checkpoint confirms that the chain reaches the digest the custodian retained. If either check falls short, investigate before relying on the records.

### 3. Read the payment decision in the verified records

The report omits event payloads. Open `examples/export/records.ndjson` read-only in a text editor. Each line is one record. Follow the `subject` field for `invoice-101` after the chain begins at sequence 1.

| Sequence | Action | What the record says |
|---|---|---|
| 2 | `request.review` | A EUR 25 invoice was sent for review. |
| 3 | `invoice.pay` | The recorded outcome was `deny`, the reason was `Review pending`, and the decision was `hold`. |
| 4 | `request.close` | The review request closed. This entry records no payment approval or settlement. |

### 4. Check the conflicting copy against the same checkpoint

Use `log` for a raw event stream. This mode checks the chain and checkpoints without checking a package signature. First check the original stream, then the disputed copy.

```sh
./constellation-verifier log -file examples/export/records.ndjson -anchors examples/trust/anchors.txt
./constellation-verifier log -file examples/altered.jsonl -anchors examples/trust/anchors.txt
echo $?
```

The original returns **VERIFIED**. The second returns **BROKEN** at sequence 3 with exit code **1**. Compare line 3 in both files. In the altered copy, the reason reads `Review bypassed`. The verifier identifies the first inconsistent record. The comparison reveals the changed text. Preserve both copies and ask the evidence custodian to reconcile their origins. The mismatch alone cannot identify who made the change.

### 5. Check whether the checkpoint covers the payment attempt

```sh
./constellation-verifier log -file examples/export/records.ndjson -anchors examples/trust/prefix.txt
echo $?
```

Expect **UNVERIFIABLE** with exit code **7**. This checkpoint covers only records 1 and 2. The payment attempt falls just outside that range. In a real review, request an independently retained checkpoint covering the end of the snapshot and repeat step 2. A matching earlier checkpoint leaves the payment decision unconfirmed.

### 6. Document the finding and its limits

Using the full checkpoint from step 2, a sample audit workpaper could read as follows.

> The verified export for invoice-101 records a denied payment attempt while review was pending. The conflicting copy failed its integrity check at record 3. To determine whether any funds moved, reconcile the invoice against the payment ledger and bank settlement records.

Keep the original evidence, checkpoint and signer references, reports, and reconciliation notes together under your evidence retention policy. Print the HTML report or save it as a PDF from your browser. The report itself is unsigned.

### Optional practice with JSON output

```sh
./constellation-verifier log -file examples/export/records.ndjson \
  -anchors examples/trust/anchors.txt -format json > chain-review.json
echo $?
```

On macOS or Linux, run `./scripts/verify-examples.sh` to check the bundled verdicts automatically.

---

## License

Copyright 2026 Paralux AI, Inc. Distributed under the [Apache License, Version 2.0](LICENSE).
