package main

import (
	"sort"
	"strings"
	"testing"
)

func TestEveryContainerFragmentNamesItsBundle(t *testing.T) {
	for _, s := range shippedProfiles(t) {
		class := s.doc.label(containerClasses...)
		if class != "" && s.doc.label("sbob/bundle", "signature.kubescape.io/bundle") == "" {
			t.Errorf("%s: a fragment of class %s names no bundle, so no agent assembles it", s.file, class)
		}
	}
}

func TestEveryBundleShipsItsRuntimeFragment(t *testing.T) {
	classes := map[string]map[string][]string{}
	for _, s := range shippedProfiles(t) {
		class := s.doc.label(containerClasses...)
		bundle := s.doc.label("sbob/bundle", "signature.kubescape.io/bundle")
		if class == "" || bundle == "" {
			continue
		}
		if classes[bundle] == nil {
			classes[bundle] = map[string][]string{}
		}
		classes[bundle][class] = append(classes[bundle][class], s.file)
	}
	var missing []string
	for bundle, byClass := range classes {
		if len(byClass["base"]) > 0 && len(byClass["runtime"]) == 0 {
			missing = append(missing, bundle+" ("+strings.Join(byClass["base"], ", ")+")")
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("bundle %s has a base fragment and no runtime fragment: the runtime stage of its container is not described", m)
	}
}

func TestNoContainerFragmentKeepsTheRuncExemption(t *testing.T) {
	for _, s := range shippedProfiles(t) {
		class := s.doc.label(containerClasses...)
		if class != "base" && class != "admission" && class != "overlay" {
			continue
		}
		if r := s.doc.runcExemptRules(); len(r) > 0 {
			t.Errorf("%s: fragment of class %s exempts the runc init processes in %v; the runtime fragment judges the runtime stage in its place", s.file, class, r)
		}
	}
}
