package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// This order is part of the v1 byte format, independent of JSON member order.
var provenanceNames = strings.Fields("component component_version posture execution_id module module_version pod_instance credential_scope document_version ingestion_job external_service")
var stringNames = strings.Fields("schema event_id recorded_at session orbit_id bulkhead_context actor actor_kind action outcome prev_event_hash hash subject reason rule")

type entry struct {
	seq                       uint64
	tick                      int64
	fields, provenance, attrs map[string]string
}

func parseEntry(data []byte) (entry, error) {
	var raw map[string]json.RawMessage
	var e entry
	if strictJSON(data, &raw) != nil {
		return e, badInput
	}
	e.fields = map[string]string{}
	for _, k := range stringNames {
		v, exists := raw[k]
		if !exists && (k == "subject" || k == "reason" || k == "rule") {
			continue
		}
		var value string
		if json.Unmarshal(v, &value) != nil {
			return e, badInput
		}
		e.fields[k] = value
		delete(raw, k)
	}
	if json.Unmarshal(raw["sequence"], &e.seq) != nil || json.Unmarshal(raw["monotonic_ns"], &e.tick) != nil || json.Unmarshal(raw["provenance"], &e.provenance) != nil {
		return e, badInput
	}
	if v, ok := raw["attributes"]; ok {
		if json.Unmarshal(v, &e.attrs) != nil {
			return e, badInput
		}
		delete(raw, "attributes")
	}
	if len(raw) != 3 {
		return e, badInput
	}
	for k := range e.provenance {
		found := false
		for _, name := range provenanceNames {
			if k == name {
				found = true
				break
			}
		}
		if !found {
			return e, badInput
		}
	}
	f := e.fields
	if _, err := time.Parse(time.RFC3339Nano, f["recorded_at"]); err != nil {
		return e, badInput
	}
	if f["orbit_id"] == "" || f["action"] == "" || f["actor_kind"] == "" || f["outcome"] == "" {
		return e, badInput
	}
	kind, actor := f["actor_kind"], f["actor"]
	if kind == "system" && actor == "system" {
		f["actor"] = ""
	} else {
		id, ok := strings.CutPrefix(actor, kind+":")
		if !ok || id == "" {
			return e, badInput
		}
		f["actor"] = id
	}
	return e, nil
}

// A signed package commits to the exact serialized record as well as
// the logical digest. Raw log mode only requires the latter.
func (e entry) canonical() []byte {
	var buf bytes.Buffer
	buf.WriteByte('{')
	write := func(key string, value any) {
		b, _ := json.Marshal(value)
		if buf.Len() > 1 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `"%s":%s`, key, b)
	}
	f := e.fields
	write("schema", f["schema"])
	write("sequence", e.seq)
	write("event_id", f["event_id"])
	write("recorded_at", f["recorded_at"])
	write("monotonic_ns", e.tick)
	for _, k := range []string{"session", "orbit_id", "bulkhead_context"} {
		write(k, f[k])
	}
	actor := f["actor_kind"]
	if f["actor"] != "" {
		actor += ":" + f["actor"]
	}
	write("actor", actor)
	for _, k := range []string{"actor_kind", "action", "outcome"} {
		write(k, f[k])
	}
	for _, k := range []string{"subject", "reason", "rule"} {
		if f[k] != "" {
			write(k, f[k])
		}
	}
	var prov bytes.Buffer
	prov.WriteByte('{')
	for _, k := range provenanceNames {
		if value := e.provenance[k]; value != "" {
			if prov.Len() > 1 {
				prov.WriteByte(',')
			}
			b, _ := json.Marshal(value)
			fmt.Fprintf(&prov, `"%s":%s`, k, b)
		}
	}
	prov.WriteByte('}')
	write("provenance", json.RawMessage(prov.Bytes()))
	if len(e.attrs) > 0 {
		write("attributes", e.attrs)
	}
	write("prev_event_hash", f["prev_event_hash"])
	write("hash", f["hash"])
	buf.WriteByte('}')
	return buf.Bytes()
}

type encodingBuffer []byte

func (b *encodingBuffer) number(n uint64) { *b = binary.BigEndian.AppendUint64(*b, n) }
func (b *encodingBuffer) text(parts ...string) {
	for _, v := range parts {
		b.number(uint64(len(v)))
		*b = append(*b, v...)
	}
}
func (b encodingBuffer) digest() string { return fmt.Sprintf("sha-256:%x", sha256.Sum256(b)) }
func initial(chain string) string {
	var b encodingBuffer
	b.text("constellation.audit.chain.v1", "genesis", chain)
	return b.digest()
}
func (e entry) digest() string {
	var b encodingBuffer
	f := e.fields
	b.text("constellation.audit.chain.v1", f["schema"], f["prev_event_hash"])
	b.number(e.seq)
	b.text(f["recorded_at"])
	b.number(uint64(e.tick))
	b.text(f["session"], f["orbit_id"], f["bulkhead_context"], f["actor_kind"], f["actor"], f["action"], f["outcome"], f["subject"], f["reason"], f["rule"])
	for _, k := range provenanceNames {
		b.text(k, e.provenance[k])
	}
	keys := make([]string, 0, len(e.attrs))
	for k := range e.attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.number(uint64(len(keys)))
	for _, k := range keys {
		b.text(k, e.attrs[k])
	}
	return b.digest()
}

type checkpoints struct {
	orbit, chain string
	heads        map[uint64]string
	last         uint64
}

func readAnchors(path string) (checkpoints, error) {
	a := checkpoints{heads: make(map[uint64]string)}
	if path == "" {
		return a, nil
	}
	b, err := readLimited(path, 8<<20)
	if err != nil {
		return a, badInput
	}
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 || strings.HasPrefix(parts[0], "#") {
			continue
		}
		if parts[0] != "constellation-audit-anchor/1" {
			return a, badInput
		}
		vals := map[string]string{}
		for _, item := range parts[1:] {
			k, v, ok := strings.Cut(item, "=")
			if !ok || v == "" || vals[k] != "" {
				return a, badInput
			}
			switch k {
			case "orbit", "chain", "at", "seq", "head", "source":
				vals[k] = v
			default:
				return a, badInput
			}
		}
		n, err := strconv.ParseUint(vals["seq"], 10, 64)
		if err != nil || n == 0 || vals["orbit"] == "" || vals["chain"] == "" {
			return a, badInput
		}
		if _, err := time.Parse(time.RFC3339Nano, vals["at"]); err != nil {
			return a, badInput
		}
		head := vals["head"]
		raw, ok := strings.CutPrefix(head, "sha-256:")
		if _, err := hex.DecodeString(raw); !ok || len(raw) != 64 || err != nil {
			return a, badInput
		}
		if a.last > 0 && (a.chain != vals["chain"] || a.orbit != vals["orbit"]) {
			return a, badInput
		}
		if old, exists := a.heads[n]; exists && old != head {
			return a, badInput
		}
		a.orbit, a.chain = vals["orbit"], vals["chain"]
		a.heads[n] = head
		a.last = max(a.last, n)
	}
	return a, nil
}

func verifyRecords(r io.Reader, path string) report {
	return checkPackageRecords(r, path, "", "", "", 0, 0, "")
}

func checkPackageRecords(r io.Reader, path, orbit, chain, head string, count, witnessSeq uint64, witnessHead string) report {
	out := report{Scope: "Flight Recorder chain"}
	fail := func(status, why string, at uint64) report {
		out.Status, out.Reason, out.At = status, why, at
		return out
	}
	a, err := readAnchors(path)
	if err != nil {
		return fail("unverifiable", "Cannot read a consistent v1 anchor set for one chain.", 0)
	}
	reader := bufio.NewReaderSize(r, 1<<20)
	var last string
	for {
		data, err := reader.ReadSlice('\n')
		n := out.Records + 1
		if err == io.EOF {
			if len(data) > 0 {
				return fail("broken", "Unterminated final record.", n)
			}
			break
		}
		if err != nil {
			return fail("unverifiable", "Read failed or a line exceeds 1 MiB.", n)
		}
		e, err := parseEntry(bytes.TrimSuffix(data, []byte{'\n'}))
		if err != nil {
			return fail("unverifiable", "Malformed or unsupported record encoding.", n)
		}
		f := e.fields
		if f["schema"] != "constellation.audit.v1" {
			return fail("unverifiable", "Unsupported audit record schema.", n)
		}
		if count > 0 && !bytes.Equal(e.canonical(), data[:len(data)-1]) {
			return fail("broken", "Signed record has a noncanonical encoding.", n)
		}
		if e.seq != n {
			return fail("broken", "Missing, repeated or out-of-order record.", n)
		}
		if n == 1 {
			id := e.attrs["chain_id"]
			if id == "" || f["subject"] != id || f["action"] != "chain.genesis" {
				return fail("broken", "Expected a chain genesis record.", 1)
			}
			if e.attrs["hash_algorithm"] != "sha-256" {
				return fail("unverifiable", "Unsupported chain hash algorithm.", 1)
			}
			if count > 0 && (orbit != f["orbit_id"] || chain != id) {
				return fail("broken", "Export and genesis identify different chains.", 1)
			}
			orbit, chain = f["orbit_id"], id
			if a.last > 0 && (a.orbit != orbit || a.chain != chain) {
				return fail("unverifiable", "Independent anchors belong to another chain.", 1)
			}
			last = initial(id)
		} else if f["action"] == "chain.genesis" {
			return fail("broken", "Unexpected second genesis.", n)
		}
		if f["orbit_id"] != orbit || f["prev_event_hash"] != last {
			return fail("broken", "Record identity or previous digest changed.", n)
		}
		last = e.digest()
		if f["hash"] != last || f["event_id"] != "ev-"+last[8:24] {
			return fail("broken", "Record digest or event identifier mismatch.", n)
		}
		if n == witnessSeq && last != witnessHead {
			return fail("broken", "Bundled witness disagrees with record.", n)
		}
		if expected, ok := a.heads[n]; ok {
			if last != expected {
				return fail("broken", "Independent anchor disagrees with record.", n)
			}
			out.Through = n
		}
		out.Records = n
		out.Head = last
	}

	if out.Records == 0 {
		return fail("unverifiable", "No records supplied.", 0)
	}
	if out.Records < a.last || out.Records < count {
		return fail("broken", "The supplied snapshot ends before a required checkpoint. Check the snapshot date and the first missing sequence.", out.Records+1)
	}
	if count != 0 {
		if last != head || count != out.Records || witnessSeq > count {
			return fail("broken", "Export range or head mismatch.", 0)
		}
		if path == "" {
			return fail("verified", "Signed record stream checked.", 0)
		}
	}
	if a.last == 0 {
		return fail("unverifiable", "Chain is internally consistent but lacks independent anchors.", 0)
	}
	if a.last < out.Records {
		return fail("unverifiable", "Records after the last independent anchor remain unwitnessed.", a.last+1)
	}
	return fail("verified", "All record digests and supplied checkpoints match through the final record.", 0)
}
