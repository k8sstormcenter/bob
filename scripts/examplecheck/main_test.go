// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

package main

import (
	"strings"
	"testing"
)

func doc(t *testing.T, s string) *profileDoc {
	t.Helper()
	p, err := parseProfile([]byte("apiVersion: profiles.sbob/v1beta1\nkind: RuntimeProfile\nmetadata: {name: p, annotations: {sbob/generator-ref: abc1234}}\nspec:\n" + s))
	if err != nil || p == nil {
		t.Fatalf("parse: %v", err)
	}
	return p
}

func TestLostKeepsWhatTheNewFileCovers(t *testing.T) {
	base := doc(t, `  execs:
  - {path: /usr/bin/java, argsRegex: '/usr/bin/java -cp /opt/libs/a-1\.0\.jar[^ ]* app\.Main'}
  - {path: /bin/sh, args: [/bin/sh, -c, "echo ⋯"]}
  - {path: /usr/bin/env}
  opens:
  - {path: /var/www/html/wp-content/*, flags: [O_CREAT, O_WRONLY], processes: [/usr/sbin/apache2]}
  - {path: /etc/passwd, flags: [O_RDONLY]}
  egress:
  - {identifier: abc, ipAddress: 10.0.0.1, ports: [{name: TCP-443, port: 443, protocol: TCP}]}
`)
	head := doc(t, `  execs:
  - {path: /usr/bin/java, argsRegex: '/usr/bin/java -cp /opt/libs/a-1\.0\.jar[^ ]* app\.Main'}
  - {path: /bin/sh, argsRegex: '/bin/sh -c echo [A-Za-z0-9]+'}
  - {path: /usr/bin/env}
  opens:
  - {path: /var/www/html/*, flags: [O_CREAT, O_WRONLY, O_RDONLY], processes: [/usr/sbin/apache2, /usr/bin/tar]}
  - {path: /etc/passwd, flags: [O_RDONLY], processes: [/usr/bin/id]}
  egress:
  - {identifier: def, ipAddress: 10.0.0.1, ports: [{name: TCP-443, port: 443, protocol: TCP}]}
`)
	if got := lost(base, head); len(got) != 0 {
		t.Fatalf("lost %v", got)
	}
}

func TestLostNamesWhatGotNarrowerOrWent(t *testing.T) {
	base := doc(t, `  execs:
  - {path: /usr/bin/java, argsRegex: '/usr/bin/java -cp [^ ]* app\.Main'}
  - {path: /pause}
  opens:
  - {path: /var/www/html/wp-content/*, flags: [O_CREAT, O_WRONLY], processes: [/usr/sbin/apache2]}
  - {path: /var/lib/mysql/*, flags: [O_RDONLY], processes: [/usr/sbin/mariadbd, /usr/bin/du]}
  ingress:
  - {identifier: x, podSelector: {matchLabels: {app: operator}}}
`)
	head := doc(t, `  execs:
  - {path: /usr/bin/java, args: [/usr/bin/java, -cp, /opt/libs/a-1.0.jar, app.Main]}
  opens:
  - {path: /var/www/html/wp-content/backup-Q402fT93LM/index.php, flags: [O_CREAT, O_WRONLY], processes: [/usr/sbin/apache2]}
  - {path: /var/www/html/*, flags: [O_RDONLY], processes: [/usr/sbin/apache2]}
  - {path: /var/lib/mysql/*, flags: [O_RDONLY], processes: [/usr/sbin/mariadbd]}
`)
	got := strings.Join(lost(base, head), "\n")
	for _, want := range []string{"exec /usr/bin/java", "exec /pause", "open /var/www/html/wp-content/*", "open /var/lib/mysql/*", "ingress"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestUnnamedOpensAndGeneratorRef(t *testing.T) {
	p := doc(t, `  opens:
  - {path: /etc/group}
  - {path: /etc/passwd, processes: [/runc]}
`)
	if n := unnamedOpens(p); n != 1 {
		t.Fatalf("unnamed %d", n)
	}
	if r := p.generatorRef(); r != "abc1234" {
		t.Fatalf("ref %q", r)
	}
}

func TestMergeRefsCountsOneCommitWrittenTwoWaysOnce(t *testing.T) {
	got := mergeRefs(map[string][]string{"adb8b0b": {"a", "b"}, "adb8b0bdc019b3ce82f9e95652da9b109fb54cbd": {"c"}, "(none)": {"d"}, "4c3684c": {"e"}, "adb": {"f"}})
	if len(got) != 4 || len(got["adb8b0bdc019b3ce82f9e95652da9b109fb54cbd"]) != 3 || len(got["4c3684c"]) != 1 || len(got["adb"]) != 1 || len(got["(none)"]) != 1 {
		t.Fatalf("merged %v", got)
	}
}
