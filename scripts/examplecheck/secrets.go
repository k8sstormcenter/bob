// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type secretFinding struct {
	Field string
	Kind  string
}

var secretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"github token", regexp.MustCompile(`\b(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}`)},
	{"aws key id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"authorization header", regexp.MustCompile(`(?i)\bauthorization:\s*(bearer|basic)\s+[^\s'"]{4,}`)},
	{"url with credentials", regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@'"]+:[^/\s@'"]+@`)},
}

var secretKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|apikey|api-key|api_key|credential)`)

var notSecretKey = regexp.MustCompile(`(?i)(file|path|dir|name|ref|namespace|selector|helpers?|ttl)$`)

func placeholder(v string) bool {
	v = strings.Trim(v, `'"`)
	switch {
	case v == "", strings.Contains(v, "⋯"), strings.ContainsAny(v, `[]*\()|+?`):
		return true
	case strings.HasPrefix(v, "$"), strings.HasPrefix(v, "<"), strings.HasPrefix(v, "{"), strings.HasPrefix(v, "/"), strings.HasPrefix(v, "./"):
		return true
	case strings.Trim(v, "x*X.") == "", strings.EqualFold(v, "redacted"):
		return true
	}
	return false
}

func keyName(k string) string {
	return strings.TrimLeft(k, "-")
}

func keyValueHits(tokens []string) int {
	n := 0
	for i, t := range tokens {
		if k, v, ok := strings.Cut(t, "="); ok {
			if name := keyName(k); secretKey.MatchString(name) && !notSecretKey.MatchString(name) && !placeholder(v) {
				n++
			}
			continue
		}
		if strings.HasPrefix(t, "-") && i+1 < len(tokens) {
			if name := keyName(t); secretKey.MatchString(name) && !notSecretKey.MatchString(name) && !strings.HasPrefix(tokens[i+1], "-") && !placeholder(tokens[i+1]) {
				n++
			}
		}
	}
	return n
}

func scanSecrets(p *profileDoc) []secretFinding {
	var out []secretFinding
	add := func(field, kind string) { out = append(out, secretFinding{field, kind}) }
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(join(path, k), x[k])
			}
		case []any:
			var strs []string
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
				if s, ok := e.(string); ok {
					strs = append(strs, s)
				}
			}
			if len(strs) == len(x) && len(strs) > 1 && keyValueHits(strs) > 0 {
				add(path, "key and secret value in consecutive arguments")
			}
		case string:
			for _, sp := range secretPatterns {
				if sp.re.MatchString(x) {
					add(path, sp.kind)
				}
			}
			if keyValueHits(strings.Fields(strings.ReplaceAll(x, `\x20`, " "))) > 0 {
				add(path, "key=value with a secret value")
			}
		}
	}
	walk("", p.raw)
	return dedupe(out)
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

func dedupe(in []secretFinding) []secretFinding {
	seen := map[secretFinding]bool{}
	var out []secretFinding
	for _, f := range in {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

var textToken = regexp.MustCompile(`[^\s'"\[\],{}]+`)

func scanText(data []byte) []secretFinding {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil
	}
	var out []secretFinding
	for i, line := range strings.Split(string(data), "\n") {
		field := fmt.Sprintf("line %d", i+1)
		for _, sp := range secretPatterns {
			if sp.re.MatchString(line) {
				out = append(out, secretFinding{field, sp.kind})
			}
		}
		if keyValueHits(textToken.FindAllString(strings.ReplaceAll(line, `\x20`, " "), -1)) > 0 {
			out = append(out, secretFinding{field, "key and secret value"})
		}
	}
	return dedupe(out)
}
