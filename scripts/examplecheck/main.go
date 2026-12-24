// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "secrets":
		os.Exit(secretsCmd(os.Args[2:]))
	case "text":
		os.Exit(textCmd(os.Args[2:]))
	case "contract":
		os.Exit(contractCmd(os.Args[2:]))
	case "staged":
		if len(os.Args) != 4 {
			usage()
		}
		os.Exit(stagedCmd(os.Args[2], os.Args[3]))
	}
	usage()
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: examplecheck secrets FILE... | examplecheck text FILE... | examplecheck contract [--golden] FILE... | examplecheck staged BASE REPORT")
	os.Exit(2)
}

func load(file string) (*profileDoc, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return parseProfile(b)
}

func secretsCmd(files []string) int {
	hits := 0
	for _, f := range files {
		p, err := load(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			return 2
		}
		if p == nil {
			continue
		}
		for _, s := range scanSecrets(p) {
			fmt.Printf("%s: %s: %s\n", f, s.Field, s.Kind)
			hits++
		}
	}
	if hits > 0 {
		fmt.Fprintf(os.Stderr, "%d tokens or secrets in published SBoBs\n", hits)
		return 1
	}
	return 0
}

func textCmd(files []string) int {
	hits := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			return 2
		}
		for _, s := range scanText(b) {
			fmt.Printf("%s: %s: %s\n", f, s.Field, s.Kind)
			hits++
		}
	}
	if hits > 0 {
		return 1
	}
	return 0
}

func git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	return string(out), err
}

func stagedCmd(base, report string) int {
	rows, err := git("diff", "--cached", "--name-status", "--no-renames", base, "--", "example")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	refs := map[string][]string{}
	var unnamed, narrower, deleted, hosts, secrets []string
	for _, row := range strings.Split(strings.TrimSpace(rows), "\n") {
		status, path, ok := strings.Cut(row, "\t")
		if !ok || !strings.HasSuffix(path, ".yaml") {
			continue
		}
		if status == "D" {
			deleted = append(deleted, path)
			continue
		}
		head, err := load(path)
		if err != nil || head == nil {
			continue
		}
		ref := head.generatorRef()
		if ref == "" {
			ref = "(none)"
		}
		if !(head.hostPart() && head.generatorRef() == "") {
			refs[ref] = append(refs[ref], path)
		}
		if n := unnamedOpens(head); n > 0 {
			unnamed = append(unnamed, fmt.Sprintf("%s: %d opens name no process", path, n))
		}
		if head.hostPart() && !strings.HasPrefix(path, "example/host/") {
			hosts = append(hosts, path)
		}
		for _, s := range scanSecrets(head) {
			secrets = append(secrets, fmt.Sprintf("%s: %s: %s", path, s.Field, s.Kind))
		}
		if status != "M" {
			continue
		}
		old, err := git("show", base+":"+path)
		if err != nil {
			continue
		}
		if bp, err := parseProfile([]byte(old)); err == nil && bp != nil {
			for _, l := range lost(bp, head) {
				narrower = append(narrower, path+": "+l)
			}
		}
	}
	refs = mergeRefs(refs)
	stop := len(refs) > 1 || len(unnamed) > 0 || len(hosts) > 0 || len(secrets) > 0
	var b strings.Builder
	verdict := "passed"
	if stop {
		verdict = "STOPPED, nothing pushed"
	}
	fmt.Fprintf(&b, "### Example check against %s: %s\n\n", base, verdict)
	var rs []string
	n := 0
	for r, fs := range refs {
		rs = append(rs, fmt.Sprintf("%s (%d files)", r, len(fs)))
		n += len(fs)
	}
	sort.Strings(rs)
	fmt.Fprintf(&b, "%d changed files; generator refs: %s\n\n", n, strings.Join(rs, ", "))
	section(&b, "Tokens or secrets (field only)", secrets)
	section(&b, "Opens that name no process", unnamed)
	section(&b, "Host or kernel parts outside example/host/", hosts)
	section(&b, "Entries of main that no new entry covers (listed, not a stop)", narrower)
	section(&b, "Deleted example files (listed, not a stop)", deleted)
	if err := os.WriteFile(report, []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if stop {
		return 1
	}
	return 0
}

func section(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "**%s** (%d)\n\n", title, len(items))
	for i, it := range items {
		if i == 200 {
			fmt.Fprintf(b, "- … %d more\n", len(items)-200)
			break
		}
		fmt.Fprintf(b, "- `%s`\n", it)
	}
	b.WriteString("\n")
}

// mergeRefs folds a short commit ref into the longer spelling of the same commit, so that one build written both ways counts once.
func mergeRefs(refs map[string][]string) map[string][]string {
	keys := make([]string, 0, len(refs))
	for k := range refs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return len(keys[i]) > len(keys[j]) || (len(keys[i]) == len(keys[j]) && keys[i] < keys[j])
	})
	out := map[string][]string{}
	var kept []string
	for _, k := range keys {
		into := k
		for _, long := range kept {
			if len(k) >= 7 && len(k) < len(long) && strings.HasPrefix(long, k) {
				into = long
				break
			}
		}
		if into == k {
			kept = append(kept, k)
		}
		out[into] = append(out[into], refs[k]...)
	}
	return out
}
