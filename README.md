# Constellation Verifier

An offline command-line tool for auditors reviewing Constellation Flight Recorder logs and signed evidence exports. Run it on a copy of the evidence, using checkpoints and a public key you obtained separately. No Constellation installation, account, or network connection is required.

## Start here

Download the archive for your platform from [Releases](https://github.com/paralux-ai/constellation-verifier/releases), check its SHA-256 against the published checksums, and extract it. Alternatively, build from this directory with Go 1.23 or later. The verifier uses the Go standard library only.

```sh
GOPROXY=off GOWORK=off go build -trimpath -o constellation-verifier .
```

From the extracted directory or repository root, try the included synthetic records. On Windows, use `constellation-verifier.exe`.

```sh
./constellation-verifier log -file examples/export/records.ndjson -anchors examples/trust/anchors.txt
```

Expect **verified**, four checked records, and an independent checkpoint matching sequence four. Now compare two counterexamples.

```sh
./constellation-verifier log -file examples/altered.jsonl -anchors examples/trust/anchors.txt
./constellation-verifier log -file examples/export/records.ndjson -anchors examples/trust/prefix.txt
```

The first reports **broken** at sequence three. The second reports **unverifiable** beginning at sequence three because the supplied checkpoint covers only the first two records. Both return nonzero exit codes.

On macOS or Linux, run `./scripts/verify-examples.sh` to check the example verdicts automatically.

## Verify a signed package

```sh
./constellation-verifier package -dir examples/export \
  -key examples/trust/signer.pem -key-id example \
  -anchors examples/trust/anchors.txt -format html > review.html
```

Open the report in a browser to print or save it as a PDF. Use `-format json` for automated checks or omit the format for a terminal report. Write reports outside the input directory. Never redirect output over an input file. Reports include a UTC check time, verifier version, scope, verdict, counts, and the last checked digest when available. They omit record payloads. Reports are unsigned. Preserve the input files and their provenance.

The example key and anchors ship together for demonstration only. They cannot establish independent custody. Never use them to evaluate another export.

## Conduct an independent review

1. Obtain a consistent, read-only snapshot of a single chain, starting at genesis. A Flight Recorder snapshot uses `log.jsonl`. Do not inspect files being actively written.
2. Ask an independent custodian for the latest applicable checkpoint and confirm the expected chain, coverage period, and record count. Use one or more v1 anchor lines for that same chain. A checkpoint supplied by the party producing the log alone cannot establish independent custody. An old but matching checkpoint cannot prove that newer records never existed.
3. For a signed package, obtain the expected export key ID and the corresponding Ed25519 public key in PKIX PEM format from your trusted signer roster. Never supply a private key. The key ID selects an expected signer. Cryptographic verification uses the pinned public key.
4. Run the applicable command above, substituting your files. Retain the report, original inputs, trust source references, and tool version. If checks fail, preserve the evidence and ask the custodian to reconcile it. This program never repairs or rewrites a log.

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

The simulator’s rehearsal history, screenshots, redacted excerpts, database dumps and arbitrary JSON files are outside this format.

## License

Copyright 2026 Paralux AI, Inc. Distributed under the [Apache License, Version 2.0](LICENSE).
