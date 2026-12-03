// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var refKeys = []string{"sbob/generator-ref", "signature.kubescape.io/generator-ref"}

var hostClasses = []string{"kernel", "packages", "session", "custom", "host"}

type execEntry struct {
	Path      string   `yaml:"path"`
	Args      []string `yaml:"args"`
	ArgsRegex string   `yaml:"argsRegex"`
}

type openEntry struct {
	Path      string   `yaml:"path"`
	Flags     []string `yaml:"flags"`
	Processes []string `yaml:"processes"`
}

type profileDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name        string            `yaml:"name"`
		Annotations map[string]string `yaml:"annotations"`
		Labels      map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Execs   []execEntry      `yaml:"execs"`
		Opens   []openEntry      `yaml:"opens"`
		Ingress []map[string]any `yaml:"ingress"`
		Egress  []map[string]any `yaml:"egress"`
	} `yaml:"spec"`
	raw any
}

func parseProfile(data []byte) (*profileDoc, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			return nil, err
		}
		var p profileDoc
		if err := node.Decode(&p); err != nil || p.Kind != "ContainerProfile" {
			continue
		}
		if err := node.Decode(&p.raw); err != nil {
			return nil, err
		}
		return &p, nil
	}
}

func (p *profileDoc) generatorRef() string {
	for _, m := range []map[string]string{p.Metadata.Annotations, p.Metadata.Labels} {
		for _, k := range refKeys {
			if v := m[k]; v != "" {
				return v
			}
		}
	}
	return ""
}

func (p *profileDoc) hostPart() bool {
	for _, m := range []map[string]string{p.Metadata.Labels, p.Metadata.Annotations} {
		for k, v := range m {
			if strings.HasSuffix(k, "fragment-class") && slices.Contains(hostClasses, v) {
				return true
			}
		}
	}
	return strings.HasPrefix(p.Metadata.Name, "node-")
}

func unnamedOpens(p *profileDoc) int {
	n := 0
	for _, o := range p.Spec.Opens {
		if len(o.Processes) == 0 {
			n++
		}
	}
	return n
}

var standIns = []string{"a1", "1", "0123456789abcdef"}

func regexAdmits(rx string, args []string) bool {
	x, err := regexp.Compile("^(?:" + rx + ")$")
	if err != nil {
		return false
	}
	line := strings.Join(args, " ")
	if !strings.Contains(line, "⋯") {
		return x.MatchString(line)
	}
	for _, s := range standIns {
		if x.MatchString(strings.ReplaceAll(line, "⋯", s)) {
			return true
		}
	}
	return false
}

func execCovered(old execEntry, head []execEntry) bool {
	for _, e := range head {
		if e.Path != old.Path {
			continue
		}
		if len(e.Args) == 0 && e.ArgsRegex == "" {
			return true
		}
		if e.ArgsRegex == old.ArgsRegex && slices.Equal(e.Args, old.Args) {
			return true
		}
		if len(old.Args) > 0 && e.ArgsRegex != "" && regexAdmits(e.ArgsRegex, old.Args) {
			return true
		}
	}
	return false
}

func pathPattern(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range p {
		switch r {
		case '⋯':
			b.WriteString("[^/]+")
		case '*':
			b.WriteString(".*")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func subset(small, big []string) bool {
	for _, s := range small {
		if !slices.Contains(big, s) {
			return false
		}
	}
	return true
}

func openCovered(old openEntry, head []openEntry) bool {
	probe := strings.ReplaceAll(old.Path, "⋯", "x")
	for _, o := range head {
		if o.Path != old.Path && !(strings.ContainsAny(o.Path, "*⋯") && pathPattern(o.Path).MatchString(probe)) {
			continue
		}
		if len(o.Processes) > 0 && len(old.Processes) > 0 && !subset(old.Processes, o.Processes) {
			continue
		}
		if len(o.Flags) > 0 && !subset(old.Flags, o.Flags) {
			continue
		}
		return true
	}
	return false
}

func peerKey(dir string, m map[string]any) string {
	c := map[string]any{}
	for k, v := range m {
		if k != "identifier" {
			c[k] = v
		}
	}
	b, _ := yaml.Marshal(c)
	return dir + " " + strings.Join(strings.Fields(string(b)), " ")
}

func lost(base, head *profileDoc) []string {
	var out []string
	for _, e := range base.Spec.Execs {
		if !execCovered(e, head.Spec.Execs) {
			s := e.ArgsRegex
			if len(e.Args) > 0 {
				s = strings.Join(e.Args, " ")
			}
			out = append(out, fmt.Sprintf("exec %s %s", e.Path, clip(s, 160)))
		}
	}
	for _, o := range base.Spec.Opens {
		if !openCovered(o, head.Spec.Opens) {
			out = append(out, fmt.Sprintf("open %s %s [%s]", o.Path, clip(strings.Join(o.Processes, ","), 120), strings.Join(o.Flags, ",")))
		}
	}
	have := map[string]bool{}
	for _, m := range head.Spec.Ingress {
		have[peerKey("ingress", m)] = true
	}
	for _, m := range head.Spec.Egress {
		have[peerKey("egress", m)] = true
	}
	for _, p := range append(peerKeys("ingress", base.Spec.Ingress), peerKeys("egress", base.Spec.Egress)...) {
		if !have[p] {
			out = append(out, clip(p, 160))
		}
	}
	return out
}

func peerKeys(dir string, ms []map[string]any) []string {
	var out []string
	for _, m := range ms {
		out = append(out, peerKey(dir, m))
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
