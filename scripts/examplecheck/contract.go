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
	"os"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	validFragmentTypes   = []string{"kernel", "runtime", "container", "other"}
	validFragmentClasses = []string{"base", "admission", "overlay"}
	hostFragmentTypes    = []string{"kernel", "runtime", "other"}
	hostFragmentClasses  = []string{"base", "overlay"}
	containerTypes       = []string{"container", "runtime"}
)

var expectedSimNginx = map[string][2]string{
	"nginx-nginx-base":             {"container", "base"},
	"nginx-nginx-admission":        {"container", "admission"},
	"nginx-nginx-overlay-r2":       {"container", "overlay"},
	"nginx-nginx-runtime":          {"runtime", "base"},
	"nginx-nginx-runtime-exec":     {"runtime", "overlay"},
	"nginx-content-base":           {"container", "base"},
	"nginx-content-admission":      {"container", "admission"},
	"nginx-content-runtime":        {"runtime", "base"},
	"traffic-traffic-base":         {"container", "base"},
	"traffic-traffic-admission":    {"container", "admission"},
	"traffic-traffic-overlay-r2":   {"container", "overlay"},
	"traffic-traffic-runtime":      {"runtime", "base"},
	"traffic-traffic-runtime-exec": {"runtime", "overlay"},
}

var expectedHoneyHost = map[string][2]string{
	"k3s-kernel":        {"kernel", "base"},
	"k3s-packages":      {"other", "base"},
	"k3s-runtime":       {"runtime", "base"},
	"k3s-custom":        {"other", "base"},
	"k3s-node-a-custom": {"other", "overlay"},
	"k3s-node-b-custom": {"other", "overlay"},
}

type contractSpecSection struct {
	Architectures    []string         `yaml:"architectures"`
	Capabilities     []string         `yaml:"capabilities"`
	Syscalls         []string         `yaml:"syscalls"`
	Execs            []execEntry      `yaml:"execs"`
	Opens            []openEntry      `yaml:"opens"`
	Endpoints        []map[string]any `yaml:"endpoints"`
	Ingress          []map[string]any `yaml:"ingress"`
	Egress           []map[string]any `yaml:"egress"`
	RulePolicies     map[string]any   `yaml:"rulePolicies"`
	ImageID          string           `yaml:"imageID"`
	ImageTag         string           `yaml:"imageTag"`
	MatchLabels      map[string]any   `yaml:"matchLabels"`
	MatchExpressions []any            `yaml:"matchExpressions"`
	Containers       []any            `yaml:"containers"`
	InitContainers   []any            `yaml:"initContainers"`
	Ephemeral        []any            `yaml:"ephemeralContainers"`
	Subtract         *struct {
		Capabilities []string         `yaml:"capabilities"`
		Syscalls     []string         `yaml:"syscalls"`
		Execs        []execEntry      `yaml:"execs"`
		Opens        []openEntry      `yaml:"opens"`
		Endpoints    []map[string]any `yaml:"endpoints"`
		Ingress      []map[string]any `yaml:"ingress"`
		Egress       []map[string]any `yaml:"egress"`
	} `yaml:"subtract"`
}

type contractDoc struct {
	Kind     string `yaml:"kind"`
	Subject  string `yaml:"subject"`
	Metadata struct {
		Name        string            `yaml:"name"`
		Namespace   string            `yaml:"namespace"`
		Labels      map[string]string `yaml:"labels"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec contractSpecSection `yaml:"spec"`
	raw  any
}

func contractCmd(args []string) int {
	golden := false
	var files []string
	for _, a := range args {
		if a == "--golden" {
			golden = true
			continue
		}
		files = append(files, a)
	}
	if len(files) == 0 {
		usage()
	}
	errs := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			return 2
		}
		findings, count := validateContractBytes(f, b, golden)
		for _, fn := range findings {
			fmt.Printf("FAIL %s\n", fn)
			errs++
		}
		if len(findings) == 0 {
			fmt.Printf("%s: contract OK (%d RuntimeProfile docs)\n", f, count)
		}
	}
	if errs > 0 {
		return 1
	}
	return 0
}

func validateContractBytes(source string, data []byte, golden bool) ([]string, int) {
	var errs []string
	if bytes.Contains(data, []byte("(unchecked:")) {
		errs = append(errs, fmt.Sprintf("%s: contains forbidden '(unchecked:*)' string", source))
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	count := 0
	seenSim := map[string][2]string{}
	seenHoney := map[string][2]string{}
	shadowSubjects := map[string]bool{}

	for idx := 0; ; idx++ {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return append(errs, fmt.Sprintf("%s: YAML parse error: %v", source, err)), count
		}
		var d contractDoc
		if err := node.Decode(&d); err != nil || d.Kind != "RuntimeProfile" {
			continue
		}
		_ = node.Decode(&d.raw)
		count++
		docID := fmt.Sprintf("%s#%d(%s)", source, idx, d.Metadata.Name)
		errs = append(errs, checkDocUnchecked(docID, d.raw)...)
		errs = append(errs, checkDocDedup(docID, &d.Spec)...)
		if isLearnedShadow(d.Metadata.Labels, d.Metadata.Annotations) {
			errs = append(errs, checkShadowWildcards(docID, &d.Spec)...)
			subj := d.Metadata.Labels["sbob/subject-type"]
			if subj == "" {
				subj = d.Subject
			}
			shadowSubjects[subj] = true
		}
		errs = append(errs, checkFragmentMatrix(docID, &d)...)

		ft := d.Metadata.Labels["sbob/fragment-type"]
		fc := d.Metadata.Labels["sbob/fragment-class"]
		if d.Metadata.Annotations["sbob/managed-by"] == "User" && ft != "" && fc != "" {
			if d.Metadata.Namespace == "sim-nginx" {
				seenSim[d.Metadata.Name] = [2]string{ft, fc}
			}
			if d.Metadata.Namespace == "honey" {
				seenHoney[d.Metadata.Name] = [2]string{ft, fc}
			}
		}
	}
	if count == 0 {
		errs = append(errs, fmt.Sprintf("%s: contains 0 RuntimeProfile documents", source))
	}
	if golden {
		errs = append(errs, compareExpectedSet(source, "sim-nginx", seenSim, expectedSimNginx)...)
		errs = append(errs, compareExpectedSet(source, "honey", seenHoney, expectedHoneyHost)...)
		if !shadowSubjects["container"] || !shadowSubjects["host"] {
			errs = append(errs, fmt.Sprintf("%s: golden fixture must include both container and host learned shadow documents", source))
		}
	}
	return errs, count
}

func compareExpectedSet(source, label string, got, want map[string][2]string) []string {
	var errs []string
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s: missing %s fragment %s", source, label, k))
		} else if g != w {
			errs = append(errs, fmt.Sprintf("%s: %s fragment %s has %v, want %v", source, label, k, g, w))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			errs = append(errs, fmt.Sprintf("%s: unexpected %s fragment %s", source, label, k))
		}
	}
	return errs
}

func checkDocUnchecked(docID string, v any) []string {
	var errs []string
	switch t := v.(type) {
	case string:
		if strings.Contains(t, "(unchecked:") {
			errs = append(errs, fmt.Sprintf("%s: forbidden '(unchecked:*)' in value %q", docID, clip(t, 80)))
		}
	case map[string]any:
		for k, val := range t {
			if strings.Contains(k, "(unchecked:") {
				errs = append(errs, fmt.Sprintf("%s: forbidden '(unchecked:*)' in key %q", docID, k))
			}
			errs = append(errs, checkDocUnchecked(docID, val)...)
		}
	case []any:
		for _, val := range t {
			errs = append(errs, checkDocUnchecked(docID, val)...)
		}
	}
	return errs
}

func checkDocDedup(docID string, s *contractSpecSection) []string {
	var errs []string
	checkOne := func(sec string, caps, syscalls []string, execs []execEntry, opens []openEntry, eps, ing, eg []map[string]any) {
		seenCap := map[string]bool{}
		for _, c := range caps {
			if seenCap[c] {
				errs = append(errs, fmt.Sprintf("%s: duplicate %s.capabilities %q", docID, sec, c))
			}
			seenCap[c] = true
		}
		seenSys := map[string]bool{}
		for _, sc := range syscalls {
			if seenSys[sc] {
				errs = append(errs, fmt.Sprintf("%s: duplicate %s.syscalls %q", docID, sec, sc))
			}
			seenSys[sc] = true
		}
		seenExec := map[string]bool{}
		for _, e := range execs {
			if len(e.Args) > 0 && e.ArgsRegex != "" {
				errs = append(errs, fmt.Sprintf("%s: %s.execs entry %q sets both args and argsRegex", docID, sec, e.Path))
			}
			k := e.Path + "\x00" + strings.Join(e.Args, "\x01") + "\x00" + e.ArgsRegex
			if seenExec[k] {
				errs = append(errs, fmt.Sprintf("%s: duplicate %s.execs entry for %q", docID, sec, e.Path))
			}
			seenExec[k] = true
		}
		seenOpen := map[string]bool{}
		for _, o := range opens {
			fl := slices.Clone(o.Flags)
			pr := slices.Clone(o.Processes)
			sort.Strings(fl)
			sort.Strings(pr)
			k := o.Path + "\x00" + strings.Join(fl, ",") + "\x00" + strings.Join(pr, ",")
			if seenOpen[k] {
				errs = append(errs, fmt.Sprintf("%s: duplicate %s.opens entry for %q", docID, sec, o.Path))
			}
			seenOpen[k] = true
		}
		seenEP := map[string]bool{}
		for _, ep := range eps {
			b, _ := yaml.Marshal(ep)
			k := string(b)
			if seenEP[k] {
				errs = append(errs, fmt.Sprintf("%s: duplicate %s.endpoints entry", docID, sec))
			}
			seenEP[k] = true
		}
		for dir, peers := range map[string][]map[string]any{"ingress": ing, "egress": eg} {
			seenID := map[string]bool{}
			for _, p := range peers {
				id, _ := p["identifier"].(string)
				if seenID[id] {
					errs = append(errs, fmt.Sprintf("%s: duplicate %s.%s identifier %q", docID, sec, dir, id))
				}
				seenID[id] = true
			}
		}
	}
	checkOne("spec", s.Capabilities, s.Syscalls, s.Execs, s.Opens, s.Endpoints, s.Ingress, s.Egress)
	if s.Subtract != nil {
		checkOne("spec.subtract", s.Subtract.Capabilities, s.Subtract.Syscalls, s.Subtract.Execs, s.Subtract.Opens, s.Subtract.Endpoints, s.Subtract.Ingress, s.Subtract.Egress)
	}
	return errs
}

func isLearnedShadow(labels, annotations map[string]string) bool {
	if labels["sbob/profile-role"] == "shadow" {
		return true
	}
	if annotations["sbob/managed-by"] == "User" || labels["sbob/profile-role"] == "suggestion" {
		return false
	}
	if labels["sbob/fragment-class"] != "" || labels["sbob/fragment-type"] != "" || labels["sbob/host-fragment"] != "" {
		return false
	}
	return true
}

func checkShadowWildcards(docID string, s *contractSpecSection) []string {
	var errs []string
	for i, o := range s.Opens {
		if strings.Contains(o.Path, "*") {
			errs = append(errs, fmt.Sprintf("%s: '*' wildcard in learned shadow spec.opens[%d].path=%q", docID, i, o.Path))
		}
		for _, p := range o.Processes {
			if strings.Contains(p, "*") {
				errs = append(errs, fmt.Sprintf("%s: '*' wildcard in learned shadow spec.opens[%d].processes=%q", docID, i, p))
			}
		}
	}
	for i, e := range s.Execs {
		if strings.Contains(e.Path, "*") {
			errs = append(errs, fmt.Sprintf("%s: '*' wildcard in learned shadow spec.execs[%d].path=%q", docID, i, e.Path))
		}
		for _, a := range e.Args {
			if strings.Contains(a, "*") {
				errs = append(errs, fmt.Sprintf("%s: '*' wildcard in learned shadow spec.execs[%d].args=%q", docID, i, a))
			}
		}
	}
	return errs
}

func checkFragmentMatrix(docID string, d *contractDoc) []string {
	var errs []string
	labels := d.Metadata.Labels
	annotations := d.Metadata.Annotations
	ft := labels["sbob/fragment-type"]
	fc := labels["sbob/fragment-class"]
	hf := labels["sbob/host-fragment"]
	role := labels["sbob/profile-role"]

	if role == "shadow" {
		if fc == "runtime" {
			errs = append(errs, fmt.Sprintf("%s: deprecated sbob/fragment-class='runtime' on learned shadow", docID))
		}
		return errs
	}
	if ft == "" && fc == "" && hf == "" {
		return nil
	}
	if fc == "runtime" {
		errs = append(errs, fmt.Sprintf("%s: deprecated sbob/fragment-class='runtime' is forbidden; use sbob/fragment-type='runtime' x sbob/fragment-class='base'|'overlay'", docID))
	}
	if ft == "" {
		errs = append(errs, fmt.Sprintf("%s: fragment carries class %q without sbob/fragment-type", docID, fc))
	} else if !slices.Contains(validFragmentTypes, ft) {
		errs = append(errs, fmt.Sprintf("%s: invalid sbob/fragment-type=%q", docID, ft))
	}
	if fc == "" {
		errs = append(errs, fmt.Sprintf("%s: fragment carries type %q without sbob/fragment-class", docID, ft))
	} else if !slices.Contains(validFragmentClasses, fc) {
		errs = append(errs, fmt.Sprintf("%s: invalid sbob/fragment-class=%q", docID, fc))
	}
	authored := annotations["sbob/managed-by"] == "User" && role != "suggestion"
	if authored {
		if b := labels["sbob/bundle"]; b == "" || len(b) > 63 {
			errs = append(errs, fmt.Sprintf("%s: authored fragment must carry non-empty sbob/bundle (1..63 chars), got %q", docID, b))
		}
	}
	isHost := d.Subject == "host" || labels["sbob/subject-type"] == "host" || hf != ""
	if isHost {
		if d.Subject != "host" || labels["sbob/subject-type"] != "host" {
			errs = append(errs, fmt.Sprintf("%s: host fragment must set subject='host' and sbob/subject-type='host'", docID))
		}
		if ft != "" && !slices.Contains(hostFragmentTypes, ft) {
			errs = append(errs, fmt.Sprintf("%s: host fragment cannot use sbob/fragment-type=%q", docID, ft))
		}
		if fc != "" && !slices.Contains(hostFragmentClasses, fc) {
			errs = append(errs, fmt.Sprintf("%s: host fragment cannot use sbob/fragment-class=%q", docID, fc))
		}
		if hf != "" && fc != "" && hf != fc {
			errs = append(errs, fmt.Sprintf("%s: sbob/host-fragment=%q disagrees with sbob/fragment-class=%q", docID, hf, fc))
		}
		if !strings.HasPrefix(labels["sbob/workload-container-name"], "host-") {
			errs = append(errs, fmt.Sprintf("%s: host fragment workload-container-name=%q must start with 'host-'", docID, labels["sbob/workload-container-name"]))
		}
		if _, ok := labels["sbob/profile-fragment"]; ok {
			errs = append(errs, fmt.Sprintf("%s: host fragment must not carry sbob/profile-fragment", docID))
		}
	} else {
		if d.Subject != "" && d.Subject != "container" {
			errs = append(errs, fmt.Sprintf("%s: container fragment has subject=%q; want 'container'", docID, d.Subject))
		}
		if st := labels["sbob/subject-type"]; st != "" && st != "container" {
			errs = append(errs, fmt.Sprintf("%s: container fragment has sbob/subject-type=%q; want 'container'", docID, st))
		}
		if ft != "" && !slices.Contains(containerTypes, ft) {
			errs = append(errs, fmt.Sprintf("%s: container fragment cannot use sbob/fragment-type=%q", docID, ft))
		}
		if labels["sbob/host-fragment"] != "" || labels["sbob/host-fragment-base"] != "" {
			errs = append(errs, fmt.Sprintf("%s: container fragment must not carry host fragment labels", docID))
		}
	}
	return errs
}
