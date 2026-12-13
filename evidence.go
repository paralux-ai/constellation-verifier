package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Field order is part of the canonical encoding. All keys are ASCII,
// all numbers are unsigned integers and no field is optional.
type exportManifest struct {
	Build      string `json:"build_revision"`
	Chain      string `json:"chain_id"`
	Component  string `json:"component"`
	Created    string `json:"created_at"`
	ID         string `json:"export_id"`
	From       uint64 `json:"from"`
	Grant      string `json:"grant"`
	Head       string `json:"observed_head"`
	Orbit      string `json:"orbit"`
	Purpose    string `json:"purpose"`
	Redactions uint64 `json:"redacted_count"`
	Qualifier  string `json:"redacted_count_qualifier"`
	Schema     string `json:"schema"`
	Source     string `json:"source_revision"`
	Streams    map[string]struct {
		Size   uint64 `json:"bytes"`
		Digest string `json:"sha256"`
	} `json:"streams"`
	Subject    string `json:"subject"`
	To         uint64 `json:"to"`
	Verdict    string `json:"verdict"`
	Visibility string `json:"visibility"`
	Absent     string `json:"witness_absent_reason"`
}

type exportSummary struct {
	Set       string `json:"anchor_set"`
	Members   uint64 `json:"anchor_set_members"`
	Source    string `json:"anchor_source"`
	Taken     string `json:"anchor_taken_at"`
	Anchored  uint64 `json:"anchored_through"`
	Broken    string `json:"broken"`
	Break     uint64 `json:"broken_at"`
	BreakTime string `json:"broken_at_time"`
	Chain     string `json:"chain_id"`
	Checked   string `json:"checked_at"`
	Detail    string `json:"detail"`
	From      uint64 `json:"from"`
	Head      string `json:"head_digest"`
	Last      uint64 `json:"head_sequence"`
	Orbit     string `json:"orbit"`
	Count     uint64 `json:"records"`
	State     string `json:"state"`
	To        uint64 `json:"to"`
	Reason    string `json:"unverifiable"`
	Through   uint64 `json:"verified_through"`
}

type exportSignature struct {
	Algorithm string `json:"algorithm"`
	ID        string `json:"key_id"`
	Value     string `json:"signature_base64"`
}

// The JSON encoder leaves two Unicode separators escaped even with HTML
// escaping off. Preserve escaped backslashes so literal text survives.
var exportSeparators = strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")

func exactMetadata(data []byte, dst any) bool {
	if strictJSON(data, dst) != nil {
		return false
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(dst) != nil {
		return false
	}
	return exportSeparators.Replace(strings.TrimSuffix(b.String(), "\n")) == string(data)
}

func publicPin(path string) ed25519.PublicKey {
	data, err := readLimited(path, 16<<10)
	if err != nil {
		return nil
	}
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil
	}
	block, tail := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(tail) != 0 {
		return nil
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	pin, _ := key.(ed25519.PublicKey)
	return pin
}

func authenticExport(data []byte, sig exportSignature, pin ed25519.PublicKey) bool {
	if len(sig.Value) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(sig.Value)
	if err != nil || len(raw) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(raw) != sig.Value {
		return false
	}
	h := sha256.New()
	h.Write([]byte("constellation-activity-export/v1\n"))
	h.Write(data)
	return ed25519.Verify(pin, h.Sum(nil), raw)
}

func (m exportManifest) consistent(v exportSummary) bool {
	for _, s := range []string{m.ID, m.Build, m.Source, m.Component, m.Grant, m.Orbit, m.Subject, m.Purpose, m.Head, m.Chain} {
		if strings.TrimSpace(s) == "" {
			return false
		}
	}
	_, createdErr := time.Parse(time.RFC3339Nano, m.Created)
	_, checkedErr := time.Parse(time.RFC3339Nano, v.Checked)
	return createdErr == nil && checkedErr == nil && m.To != 0 &&
		v.State == m.Verdict && v.Chain == m.Chain && v.Orbit == m.Orbit && v.Head == m.Head &&
		v.From == m.From && v.To == m.To && v.Last == m.To && v.Count == m.To && v.Through == m.To &&
		v.Broken == "" && v.Break == 0 && v.BreakTime == "" && (v.Set == "") == (v.Members == 0)
}

// A bundled witness is a signed statement. Bind its claims to the signed
// summary, then pass its position and digest to the independent record walk.
func (m exportManifest) witnessDigest(v exportSummary, data []byte) (string, bool) {
	switch v.State {
	case "verified":
		if v.Anchored != m.To || v.Reason != "" || m.Absent != "" {
			return "", false
		}
	case "unverifiable":
		switch v.Reason {
		case "no_anchor", "witness_not_enabled":
			return "", m.Absent == v.Reason && v.Anchored == 0 && len(data) == 0 && v.Taken == "" && v.Source == "" && v.Set == ""
		case "tail_unanchored":
			if m.Absent != "" || v.Anchored == 0 || v.Anchored >= m.To {
				return "", false
			}
		default:
			return "", false
		}
	default:
		return "", false
	}
	line := strings.TrimSuffix(string(data), "\n")
	if !utf8.Valid(data) || strings.ContainsAny(line, "\r\n") {
		return "", false
	}
	parts := strings.Fields(line)
	if len(parts) < 6 || len(parts) > 7 || parts[0] != "constellation-audit-anchor/1" {
		return "", false
	}
	fields := make(map[string]string)
	for _, part := range parts[1:] {
		k, val, ok := strings.Cut(part, "=")
		switch k {
		case "chain", "orbit", "seq", "source", "head", "at":
		default:
			return "", false
		}
		if !ok || val == "" || fields[k] != "" {
			return "", false
		}
		fields[k] = val
	}
	source := fields["source"]
	if source == "-" {
		source = ""
	}
	at, e1 := time.Parse(time.RFC3339Nano, fields["at"])
	taken, e2 := time.Parse(time.RFC3339Nano, v.Taken)
	return fields["head"], e1 == nil && e2 == nil && at.Equal(taken) && fields["head"] != "" && source == v.Source &&
		fields["chain"] == m.Chain && fields["orbit"] == m.Orbit && fields["seq"] == strconv.FormatUint(v.Anchored, 10)
}

func exportFiles(dir string) (map[string][]byte, string) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, "A package directory is required."
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, "Cannot open the package directory."
	}
	defer d.Close()
	names, err := d.Readdirnames(7)
	if err != nil || len(names) < 4 {
		return nil, "Required package files are missing."
	}
	if len(names) > 6 {
		return nil, "Unexpected package contents."
	}
	files := make(map[string][]byte)
	left := int64(100 << 20)
	for _, name := range names {
		limit := left
		switch name {
		case "status.json":
			// Local receiver state is outside the signed manifest. Never
			// interpret its contents or use it as evidence of delivery.
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || !info.Mode().IsRegular() {
				return nil, "Invalid receiver status sidecar."
			}
			continue
		case "signature.json", "manifest.json", "verification.json", "records.ndjson":
		case "witness.txt":
			limit = min(limit, 4096)
		default:
			return nil, "Unexpected package contents."
		}
		b, err := readLimited(filepath.Join(dir, name), limit)
		if err != nil || len(b) == 0 {
			return nil, "A package file is empty, unreadable or exceeds its size limit."
		}
		left -= int64(len(b))
		files[name] = b
	}
	for _, name := range []string{"signature.json", "manifest.json", "verification.json", "records.ndjson"} {
		if files[name] == nil {
			return nil, "Required package files are missing."
		}
	}
	return files, ""
}

func verifyPackage(dir, keyPath, keyID, anchorsPath string) report {
	unavailable := func(reason string) report { return report{Scope: "package", Status: "unverifiable", Reason: reason} }
	broken := func(reason string) report { return report{Scope: "package", Status: "broken", Reason: reason} }
	if strings.TrimSpace(keyID) == "" || keyPath == "" {
		return unavailable("Supply a pinned signing key and key ID.")
	}
	pin := publicPin(keyPath)
	if pin == nil {
		return unavailable("Expected one Ed25519 public key in PKIX PEM format.")
	}
	files, problem := exportFiles(dir)
	if problem != "" {
		return unavailable(problem)
	}
	raw := files["manifest.json"]
	var version struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &version) != nil || version.Schema != "constellation.activity-export.v1" {
		return unavailable("Unsupported package version.")
	}
	var sig exportSignature
	var m exportManifest
	if !exactMetadata(files["signature.json"], &sig) || !exactMetadata(raw, &m) || m.Schema != "constellation.activity-export.v1" {
		return broken("Invalid or noncanonical signature or manifest metadata.")
	}
	if sig.Algorithm != "ed25519-sha256" {
		return unavailable("Unsupported signature algorithm.")
	}
	if sig.ID != keyID {
		return unavailable("The package signer does not match the pinned key ID.")
	}
	if !authenticExport(raw, sig, pin) {
		return broken("Signature verification failed with the pinned public key.")
	}
	if m.From != 1 || m.Visibility != "all" || m.Redactions != 0 || m.Qualifier != "all_visibility_no_filter" {
		return unavailable("Only complete, unredacted exports starting at genesis are supported.")
	}
	for name, desc := range m.Streams {
		switch name {
		case "records.ndjson", "verification.json", "witness.txt":
		default:
			return unavailable("Unsupported signed stream.")
		}
		data, ok := files[name]
		if !ok {
			return unavailable("A signed stream is missing.")
		}
		sum := sha256.Sum256(data)
		if desc.Size != uint64(len(data)) || desc.Digest != hex.EncodeToString(sum[:]) {
			return broken("A stream differs from its signed size or digest.")
		}
	}
	if len(m.Streams) != len(files)-2 {
		return broken("The package contains an unsigned stream.")
	}
	var v exportSummary
	if !exactMetadata(files["verification.json"], &v) || !m.consistent(v) {
		return broken("The verification summary is invalid or contradicts the signed range.")
	}
	if v.Set != "" {
		return unavailable("Bundled anchor sets are unsupported.")
	}
	witness := files["witness.txt"]
	if len(witness) > 0 {
		if !bytes.HasPrefix(witness, []byte("constellation-audit-anchor/1 ")) {
			return unavailable("Unsupported bundled witness format.")
		}
		if anchorsPath != "" {
			bundled, err := os.Stat(filepath.Join(dir, "witness.txt"))
			external, externalErr := os.Stat(anchorsPath)
			if err != nil || externalErr != nil {
				return unavailable("Cannot establish the independent anchor source.")
			}
			if os.SameFile(bundled, external) {
				return unavailable("The bundled witness cannot serve as an independent anchor.")
			}
		}
	}
	digest, ok := m.witnessDigest(v, witness)
	if !ok {
		return broken("The witness evidence contradicts the signed verification summary.")
	}
	records := files["records.ndjson"]
	if records[len(records)-1] != '\n' {
		return broken("The signed record stream lacks its final newline.")
	}
	result := checkPackageRecords(bytes.NewReader(records), anchorsPath, m.Orbit, m.Chain, m.Head, m.To, v.Anchored, digest)
	result.Scope = "signed package and independent anchors (receiver status excluded)"
	if anchorsPath == "" {
		result.Reason = "Signature valid. " + result.Reason
		result.Scope = "signed package only (receiver status excluded)"
		if result.Status == "verified" {
			result.Status = "unverifiable"
			result.Reason = "Signature valid. No independent anchor was supplied."
			if v.Anchored == 0 {
				result.Reason = "Signature valid. No witness is bundled and no independent anchor was supplied."
			}
			if v.Anchored > 0 && v.Anchored < m.To {
				result.Reason = "Signature valid. The bundled witness covers only a prefix and no independent anchor was supplied."
			}
		}
	} else if result.Status == "verified" {
		if result.Through != m.To {
			result.Status = "unverifiable"
			result.Reason = "Signature valid. Independent anchors do not cover the entire signed range."
		} else {
			result.Reason = "Signature valid. Independent anchors cover the signed record range."
		}
	} else {
		result.Reason = "Signature valid. " + result.Reason
	}
	return result
}
