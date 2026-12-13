// Constellation Verifier is a read-only, offline auditor for v1 records.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"strings"
	"time"
)

const version = "0.1.0"

type report struct {
	Status  string `json:"status"`
	Scope   string `json:"scope"`
	Reason  string `json:"reason"`
	Records uint64 `json:"records_checked"`
	Through uint64 `json:"anchored_through"`
	At      uint64 `json:"first_issue_at,omitempty"`
	Head    string `json:"checked_head,omitempty"`
	Version string `json:"verifier_version"`
	Checked string `json:"checked_utc"`
}

const usage = `Constellation Verifier · offline audit
  constellation-verifier log -file log.jsonl -anchors anchors.txt
  constellation-verifier package -dir export -key signer.pem -key-id ID -anchors anchors.txt

Add -format text, json or html. Reports are written to standard output.
Use independent checkpoints and an independently obtained signer key.
Exit 0 verified, 1 broken, 2 usage or output error, 7 unverifiable.
`
const page = `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Constellation Verifier · {{.Status}}</title>
<style>body{margin:7vh auto;padding:0 5%;max-width:760px;font:17px/1.55 system-ui;color:#172037}header,footer{border-bottom:1px solid #acc;padding:1em 0;font-size:14px}footer{border-top:1px solid #acc;border-bottom:0;color:#425469}h1{text-transform:capitalize;margin:1em 0 0}h2{font-size:18px}dt{color:#506079}dd{margin:0 0 1em;font-weight:bold}.verified{color:#076151}.broken{color:#ac253b}.unverifiable{color:#92410b}code{overflow-wrap:anywhere}dl{background:#f2f5fa;padding:1.2em;border-radius:12px}</style>
<header>Constellation Verifier · v{{.Version}} · {{.Checked}}</header>
<h1 class="{{.Status}}">{{.Status}}</h1><p>{{.Reason}}</p>
<h2>{{.Scope}}</h2>
<dl><dt>Records checked</dt><dd>{{.Records}}</dd>
<dt>Last matching independent anchor</dt><dd>{{if .Through}}Sequence {{.Through}}{{else}}None matched{{end}}</dd>
{{if .At}}<dt>First issue at sequence</dt><dd>{{.At}}</dd>{{end}}
{{if .Head}}<dt>Last matching record digest</dt><dd><code>{{.Head}}</code></dd>{{end}}</dl>
<footer>This unsigned report covers only the supplied evidence and trust inputs. It cannot establish who controlled those inputs, whether every event was recorded, or whether an action was appropriate. Retain the original files for independent review.</footer></html>`

func emit(r report, format string, w io.Writer) error {
	r.Checked = time.Now().UTC().Format(time.RFC3339)
	r.Version = version
	switch format {
	case "html":
		return template.Must(template.New("report").Parse(page)).Execute(w, r)
	case "json":
		return json.NewEncoder(w).Encode(r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Constellation Verifier %s    %s\n%s  ·  %s\n%s\nRecords checked: %d\nIndependent anchors matched through: %d\n", version, r.Checked, strings.ToUpper(r.Status), r.Scope, r.Reason, r.Records, r.Through)
	if r.At > 0 {
		fmt.Fprintf(&b, "First issue at sequence: %d\n", r.At)
	}
	if r.Head != "" {
		fmt.Fprintf(&b, "Last matching record digest: %s\n", r.Head)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	case "version", "--version":
		fmt.Println(version)
		return 0
	case "log", "package":
	default:
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	opts := flag.NewFlagSet(args[0], flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	anchors := opts.String("anchors", "", "")
	format := opts.String("format", "text", "")
	var file, dir, key, id string
	if args[0] == "log" {
		opts.StringVar(&file, "file", "", "")
	} else {
		opts.StringVar(&dir, "dir", "", "")
		opts.StringVar(&key, "key", "", "")
		opts.StringVar(&id, "key-id", "", "")
	}
	err := opts.Parse(args[1:])
	if err == flag.ErrHelp {
		fmt.Print(usage)
		return 0
	}
	if err != nil || opts.NArg() != 0 || (file == "" && dir == "") || (*format != "text" && *format != "json" && *format != "html") {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	var r report
	if file != "" {
		f, err := regular(file)
		if err != nil {
			r = report{Scope: "Flight Recorder chain", Status: "unverifiable", Reason: "Cannot open a regular log file."}
		} else {
			defer f.Close()
			r = verifyRecords(f, *anchors)
		}
	} else {
		r = verifyPackage(dir, key, id, *anchors)
	}
	if r.Status == "verified" && (r.Through == 0 || r.Records != r.Through) {
		r.Status = "unverifiable"
		r.Reason = "Independent coverage is incomplete."
	}
	if emit(r, *format, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "Could not write report.")
		return 2
	}
	switch r.Status {
	case "verified":
		return 0
	case "broken":
		return 1
	}
	return 7
}
func main() { os.Exit(run(os.Args[1:])) }
