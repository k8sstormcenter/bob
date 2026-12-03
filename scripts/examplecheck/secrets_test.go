// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func secretDoc(t *testing.T, value string) *profileDoc {
	t.Helper()
	return doc(t, "  execs:\n  - {path: /usr/bin/app, args: [/usr/bin/app, '"+value+"']}\n")
}

func TestCredentialsAreFoundAndNeverPrinted(t *testing.T) {
	rnd := strings.Repeat("Q7x", 12)
	gh := "gh" + "p_" + rnd
	for _, c := range []struct{ value, kind string }{
		{gh, "github token"},
		{"github" + "_pat_" + rnd, "github token"},
		{"https://x-access-token:" + "gh" + "s_" + rnd + "@github.com/org/repo", "github token"},
		{"http.https://github.com/.extraheader=AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+gh)), "github token in base64"},
		{"dck" + "r_pat_" + rnd, "registry token"},
		{"AK" + "IA" + "QWERTYUIOPASDFGH", "aws key id"},
		{"-----BEGIN RSA " + "PRIVATE KEY-----", "private key block"},
		{"xo" + "xb-" + rnd, "slack token"},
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

func TestTestApplicationPasswordsAndLabTokensAreNoFinding(t *testing.T) {
	jwt := "ey" + "J" + strings.Repeat("a", 20) + ".ey" + "J" + strings.Repeat("b", 20) + "." + strings.Repeat("c", 20)
	p := doc(t, `  execs:
  - {path: /opt/kc/bin/kcadm.sh, args: [kcadm.sh, config, credentials, --user, admin, --password, lab-Default-1]}
  - {path: /usr/bin/mariadb, args: [mariadb, -uroot, -plab-root-pw, -e, 'select 1']}
  - {path: /usr/bin/mongosh, args: [mongosh, 'mongodb://root:lab-pw@mongo:27017/admin']}
  - {path: /usr/bin/curl, args: [curl, -H, 'Authorization: Bearer `+jwt+`', 'http://app/?id_token_hint=`+jwt+`&password=lab']}
`)
	if got := scanSecrets(p); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestTextNamesKindsAndLinesWithoutValues(t *testing.T) {
	rnd := strings.Repeat("Q7x", 12)
	gh := "gh" + "s_" + rnd
	jwt := "ey" + "J" + rnd + ".ey" + "J" + rnd + "." + rnd
	text := "ok line\n" +
		"  - {path: /usr/bin/git, args: [git, -c, 'http.https://github.com/.extraheader=AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+gh)) + "', fetch]}\n" +
		"GET /realms/shop/protocol/openid-connect/logout?id_token_hint=" + jwt + "\n" +
		"  - {path: /opt/kc/bin/kcadm.sh, args: [kcadm.sh, --password, lab-Default-1]}\n" +
		"remote: https://x-access-token:" + gh + "@github.com/org/repo\n"
	got := scanText([]byte(text))
	if len(got) != 2 || got[0].Field != "line 2" || got[0].Kind != "github token in base64" || got[1].Field != "line 5" || got[1].Kind != "github token" {
		t.Fatalf("got %v", got)
	}
	for _, f := range got {
		if strings.Contains(f.Field+f.Kind, rnd) {
			t.Fatal("a finding carries the value")
		}
	}
	if scanText([]byte("bin\x00ary "+gh)) != nil {
		t.Fatal("binary content is not text")
	}
}
