// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type secretFinding struct {
	Field string
	Kind  string
}

var githubToken = regexp.MustCompile(`\b(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}`)

var secretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"github token", githubToken},
	{"registry token", regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{20,}|\bglpat-[A-Za-z0-9_-]{20,}`)},
	{"aws key id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"gcp api key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"azure account key", regexp.MustCompile(`AccountKey=[A-Za-z0-9+/=]{20,}`)},
	{"private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{28,}={0,2}`)

func credentialKinds(s string) []string {
	var kinds []string
	for _, sp := range secretPatterns {
		if sp.re.MatchString(s) {
			kinds = append(kinds, sp.kind)
		}
	}
	for _, b := range base64Run.FindAllString(s, -1) {
		if githubToken.Match(decodeBase64(b)) {
			kinds = append(kinds, "github token in base64")
			break
		}
	}
	return kinds
}

func decodeBase64(s string) []byte {
	if d, err := base64.StdEncoding.DecodeString(s); err == nil {
		return d
	}
	d, _ := base64.RawStdEncoding.DecodeString(s)
	return d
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
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		case string:
			for _, k := range credentialKinds(x) {
				add(path, k)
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
		for _, k := range credentialKinds(line) {
			out = append(out, secretFinding{fmt.Sprintf("line %d", i+1), k})
		}
	}
	return dedupe(out)
}
