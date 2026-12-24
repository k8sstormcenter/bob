// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"os"
	"strings"
	"testing"
)

const goldenContractPath = "../../testdata/contract/golden-fragments.yaml"

func TestGoldenFragmentsContract(t *testing.T) {
	raw, err := os.ReadFile(goldenContractPath)
	if err != nil {
		t.Fatalf("read %s: %v", goldenContractPath, err)
	}
	errs, count := validateContractBytes(goldenContractPath, raw, true)
	if len(errs) != 0 {
		t.Fatalf("golden-fragments.yaml failed contract check:\n%s", strings.Join(errs, "\n"))
	}
	if count != 21 {
		t.Fatalf("expected 21 RuntimeProfile documents in golden-fragments.yaml, got %d", count)
	}
}

func TestContractRejectsViolations(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unchecked placeholder",
			yaml: "apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nsubject: container\nmetadata:\n  name: bad\nspec:\n  opens:\n  - path: /tmp/(unchecked:*)\n",
			want: "(unchecked:*)",
		},
		{
			name: "wildcard in learned shadow",
			yaml: "apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nsubject: container\nmetadata:\n  name: sh\n  labels:\n    sbob/profile-role: shadow\nspec:\n  opens:\n  - path: /var/log/*\n",
			want: "'*' wildcard in learned shadow",
		},
		{
			name: "duplicate open entry",
			yaml: "apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nsubject: container\nmetadata:\n  name: dup\nspec:\n  opens:\n  - path: /etc/hosts\n    flags: [O_RDONLY]\n    processes: [/bin/cat]\n  - path: /etc/hosts\n    flags: [O_RDONLY]\n    processes: [/bin/cat]\n",
			want: "duplicate spec.opens",
		},
		{
			name: "deprecated fragment-class runtime",
			yaml: "apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nsubject: container\nmetadata:\n  name: rt\n  annotations:\n    sbob/managed-by: User\n  labels:\n    sbob/bundle: b\n    sbob/fragment-class: runtime\n    sbob/subject-type: container\nspec: {}\n",
			want: "deprecated sbob/fragment-class='runtime'",
		},
		{
			name: "host fragment with admission class",
			yaml: "apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nsubject: host\nmetadata:\n  name: k3s-bad\n  annotations:\n    sbob/managed-by: User\n  labels:\n    sbob/bundle: k3s\n    sbob/fragment-type: kernel\n    sbob/fragment-class: admission\n    sbob/host-fragment: admission\n    sbob/subject-type: host\n    sbob/workload-container-name: host-kernel\nspec: {}\n",
			want: "host fragment cannot use sbob/fragment-class=\"admission\"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := validateContractBytes(tc.name+".yaml", []byte(tc.yaml), false)
			joined := strings.Join(errs, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("expected error containing %q, got:\n%s", tc.want, joined)
			}
		})
	}
}
