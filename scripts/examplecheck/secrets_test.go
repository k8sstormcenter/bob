// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"strings"
	"testing"
)

func secretDoc(t *testing.T, value string) *profileDoc {
	t.Helper()
	return doc(t, "  execs:\n  - {path: /usr/bin/app, args: [/usr/bin/app, '"+value+"']}\n")
}

func TestSecretsAreFoundAndNeverPrinted(t *testing.T) {
	rnd := strings.Repeat("Q7x", 12)
	for _, c := range []struct{ value, kind string }{
		{"gh" + "p_" + rnd, "github token"},
		{"github" + "_pat_" + rnd, "github token"},
		{"AK" + "IA" + "QWERTYUIOPASDFGH", "aws key id"},
		{"xo" + "xb-" + rnd, "slack token"},
		{"-----BEGIN RSA " + "PRIVATE KEY-----", "private key block"},
		{"ey" + "J" + rnd + ".ey" + "J" + rnd + "." + rnd, "jwt"},
		{"Authorization: Bearer " + rnd, "authorization header"},
		{"https://admin:" + rnd + "@db.example:5432/app", "url with credentials"},
		{"--password=" + rnd, "key=value with a secret value"},
		{"API_KEY=" + rnd, "key=value with a secret value"},
	} {
		got := scanSecrets(secretDoc(t, c.value))
		found := false
		for _, f := range got {
			if strings.Contains(f.Field+f.Kind, rnd) || strings.Contains(f.Field+f.Kind, "QWERTY") {
				t.Fatalf("%s: the finding carries the value", c.kind)
			}
			found = found || f.Kind == c.kind
		}
		if !found {
			t.Errorf("%s not found in %v", c.kind, got)
		}
	}
}

func TestConsecutiveFlagAndValueIsASecret(t *testing.T) {
	p := doc(t, "  execs:\n  - {path: /usr/bin/java, args: [/usr/bin/java, --user, admin, --password, lab-Default-1]}\n  - {path: /usr/bin/java, argsRegex: '/usr/bin/java --password lab-Default-1'}\n")
	got := scanSecrets(p)
	if len(got) < 2 {
		t.Fatalf("got %v", got)
	}
}

func TestFoldsClassesPlaceholdersAndPathsAreNotSecrets(t *testing.T) {
	p := doc(t, `  execs:
  - {path: /usr/bin/app, args: [/usr/bin/app, --password, ⋯, --token=$TOKEN, --secret=<secret>, --token-file=/var/run/secrets/token, --secret-name, app-tls, --api-key, '[^ ]*', --tlsSecretName=app-tls, --secret-field-selector=type=x, --ca-secret-namespace=kube-system, --registryCredentialHelpers=ecr, --token-ttl=3600]}
  - {path: /usr/bin/app, argsRegex: '/usr/bin/app --password [A-Za-z0-9]+ --token=xxxxxx'}
  opens:
  - {path: /run/secrets/kubernetes.io/serviceaccount/⋯/token, processes: [/usr/bin/app]}
`)
	if got := scanSecrets(p); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestTextNamesKindsAndLinesWithoutValues(t *testing.T) {
	rnd := strings.Repeat("Q7x", 12)
	text := "ok line\n" +
		"  - {path: /opt/kc/bin/kcadm.sh, args: [kcadm.sh, config, credentials, --user, admin, --password, " + rnd + "]}\n" +
		"GET /realms/shop/protocol/openid-connect/logout?id_token_hint=ey" + "J" + rnd + ".ey" + "J" + rnd + "." + rnd + "\n" +
		"plain --password=⋯ stays quiet\n"
	got := scanText([]byte(text))
	lines := map[string]bool{}
	jwt := false
	for _, f := range got {
		lines[f.Field] = true
		jwt = jwt || f.Field == "line 3" && f.Kind == "jwt"
	}
	if len(lines) != 2 || !lines["line 2"] || !lines["line 3"] || !jwt {
		t.Fatalf("got %v", got)
	}
	for _, f := range got {
		if strings.Contains(f.Field+f.Kind, rnd) {
			t.Fatal("a finding carries the value")
		}
	}
	if scanText([]byte("bin\x00ary "+rnd)) != nil {
		t.Fatal("binary content is not text")
	}
}
