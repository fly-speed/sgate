// Command check-package rejects credential material in a release staging tree.
// Report paths only. Never echo the matching bytes into a build log.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var forbidden = regexp.MustCompile(`(?i)(^|/)(mesh-authority|admin-.*-(sessions|users\.json)|\.env(\..*)?|id_(rsa|ed25519|ecdsa)|.*\.(pem|key|p12|pfx|jks|token|kdbx|zip|gz))$`)
var pem = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
var setting = regexp.MustCompile(`(?im)^\s*([\w-]*(?:password|secret|token|api[_-]?key|passphrase))\s*=([^\r\n]*)`)
var credential = regexp.MustCompile(`(?i)(password(_hash)?|secret|token|api[_-]?key|passphrase|private[_-]?key|^key)$`)

func placeholder(s string) bool { return s == "" || s == "replace-with-your-password" }

func safeJSON(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, v := range x {
			if credential.MatchString(k) {
				if s, ok := v.(string); !ok || !placeholder(s) {
					return false
				}
			}
			if !safeJSON(v) {
				return false
			}
		}
	case []any:
		for _, v := range x {
			if !safeJSON(v) {
				return false
			}
		}
	}
	return true
}

func check(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		reject := fmt.Errorf("unsafe release input: %s", rel)
		if forbidden.MatchString(filepath.ToSlash(rel)) || d.Type()&os.ModeSymlink != 0 {
			return reject
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return reject
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte("-----BEGIN ")) && pem.Match(data) {
			return reject
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".cf", ".conf":
			for _, m := range setting.FindAllSubmatch(data, -1) {
				if !placeholder(strings.Trim(strings.TrimSpace(string(m[2])), "\"'")) {
					return reject
				}
			}
		case ".json":
			var doc any
			if json.Unmarshal(data, &doc) != nil || !safeJSON(doc) {
				return reject
			}
		}
		return nil
	})
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check-package <staging-directory>")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
