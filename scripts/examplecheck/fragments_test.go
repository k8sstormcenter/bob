package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleRoot = "../../example"

var containerClasses = []string{"sbob/fragment-class", "signature.kubescape.io/fragment-class"}

type shippedDoc struct {
	file string
	doc  *profileDoc
}

func shippedProfiles(t *testing.T) []shippedDoc {
	t.Helper()
	var out []shippedDoc
	err := filepath.WalkDir(exampleRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "deprecated" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		p, err := load(path)
		if err != nil || p == nil {
			return nil
		}
		rel, _ := filepath.Rel(exampleRoot, path)
		out = append(out, shippedDoc{file: rel, doc: p})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no ContainerProfile under example/")
	}
	return out
}

func (p *profileDoc) label(keys ...string) string {
	for _, k := range keys {
		if v := p.Metadata.Labels[k]; v != "" {
			return v
		}
	}
	return ""
}

func (p *profileDoc) runcExemptRules() []string {
	m, _ := p.raw.(map[string]any)
	spec, _ := m["spec"].(map[string]any)
	policies, _ := spec["rulePolicies"].(map[string]any)
	var rules []string
	for _, rule := range []string{"R0002", "R0004"} {
		policy, _ := policies[rule].(map[string]any)
		allowed, _ := policy["processAllowed"].([]any)
		for _, a := range allowed {
			if s, _ := a.(string); strings.HasPrefix(s, "runc:[") {
				rules = append(rules, rule)
				break
			}
		}
	}
	return rules
}

func TestHostFragmentsKeepTheHostLabels(t *testing.T) {
	seen := 0
	for _, s := range shippedProfiles(t) {
		hf := s.doc.Metadata.Labels["kubescape.io/host-fragment"]
		if hf == "" {
			continue
		}
		seen++
		if hf != "base" && hf != "overlay" {
			t.Errorf("%s: kubescape.io/host-fragment is %q; its value is the class base or overlay, the part is in the container name", s.file, hf)
		}
		if v := s.doc.Metadata.Labels["kubescape.io/sbom-type"]; v != "node" {
			t.Errorf("%s: a host fragment carries kubescape.io/sbom-type: node, storage keeps host objects by it; got %q", s.file, v)
		}
		if c := s.doc.Metadata.Labels["kubescape.io/workload-container-name"]; !strings.HasPrefix(c, "host-") {
			t.Errorf("%s: a host fragment names its part as container host-<part>; got %q", s.file, c)
		}
		if v := s.doc.label(containerClasses...); v != "" {
			t.Errorf("%s: a host fragment carries the container class label %q; host and container fragments keep separate labels", s.file, v)
		}
		if v := s.doc.label("sbob/bundle", "signature.kubescape.io/bundle"); v != "" {
			t.Errorf("%s: a host fragment is not a member of a signed bundle; it carries bundle %q", s.file, v)
		}
		if r := s.doc.runcExemptRules(); len(r) > 0 {
			t.Errorf("%s: a host fragment carries the runc exemption in %v", s.file, r)
		}
		if !s.doc.hostPart() {
			t.Errorf("%s: the example check does not recognise this host fragment as a host part", s.file)
		}
	}
	if seen == 0 {
		t.Fatal("no host fragment under example/; the label pins check nothing")
	}
}

func TestContainerFragmentsCarryNoHostLabels(t *testing.T) {
	seen := 0
	for _, s := range shippedProfiles(t) {
		class := s.doc.label(containerClasses...)
		if class == "" {
			continue
		}
		seen++
		switch class {
		case "base", "admission", "overlay", "runtime":
		default:
			t.Errorf("%s: fragment class %q is none of base, admission, overlay, runtime", s.file, class)
		}
		for _, k := range []string{"kubescape.io/host-fragment", "kubescape.io/sbom-type"} {
			if v := s.doc.Metadata.Labels[k]; v != "" {
				t.Errorf("%s: a container fragment of class %s carries the host label %s=%q", s.file, class, k, v)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no container fragment under example/; the label pins check nothing")
	}
}
