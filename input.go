package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"unicode/utf8"
)

var badInput = errors.New("invalid input")

func regular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, badInput
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, badInput
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || !st.Mode().IsRegular() {
		f.Close()
		return nil, badInput
	}
	return f, nil
}

func readLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := regular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, badInput
	}
	return b, nil
}

// Go's JSON decoder accepts repeated names and replaces bad surrogate
// escapes. Verification must preserve one unambiguous interpretation.
func validEscapes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		if i+4 >= len(b) {
			return false
		}
		n, err := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if n < 0xd800 || n > 0xdfff {
			continue
		}
		if n >= 0xdc00 || i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
			return false
		}
		n, err = strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
		if err != nil || n < 0xdc00 || n > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

func inspectJSON(d *json.Decoder, depth int) error {
	if depth > 24 {
		return badInput
	}
	token, err := d.Token()
	if err != nil || token == nil {
		return badInput
	}
	if token != json.Delim('{') && token != json.Delim('[') {
		return nil
	}
	seen := make(map[string]bool)
	for d.More() {
		if token == json.Delim('{') {
			field, err := d.Token()
			name, ok := field.(string)
			if err != nil || !ok || seen[name] {
				return badInput
			}
			seen[name] = true
		}
		if err := inspectJSON(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func strictJSON(b []byte, target any) error {
	if !utf8.Valid(b) || !validEscapes(b) {
		return badInput
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if inspectJSON(d, 0) != nil {
		return badInput
	}
	if _, err := d.Token(); err != io.EOF {
		return badInput
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	return d.Decode(target)
}
