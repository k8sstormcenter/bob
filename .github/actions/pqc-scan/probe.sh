#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Asks every listening port what its TLS can do. Reads targets on stdin, one per line:
#   <name> <host> <port> <server name, or - for none>
# and writes one JSON object per target on stdout. Needs OpenSSL 3.5 or newer (ML-KEM groups) and jq.
# It only opens connections and does handshakes; it sends no application data.
set -u

per=${PROBE_HANDSHAKE_SECONDS:-4}
budget=${PROBE_SECONDS:-600}
linger=${PROBE_LINGER_SECONDS:-1}
started=$(date +%s)

# Key-exchange groups, by their IANA names as OpenSSL spells them.
pq_groups="X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024"
classical_groups="X25519 P-256 P-384 P-521 X448 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 brainpoolP256r1tls13 brainpoolP384r1tls13 brainpoolP512r1tls13"
# What a current Go client offers, in its order.
modern="X25519MLKEM768:X25519:P-256:P-384"
# Every group above, for a server that takes none of the four.
every=$(printf '%s' "$modern $pq_groups $classical_groups" | tr ' ' '\n' | awk 'NF && !seen[$0]++' | paste -sd: -)

openssl list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768\|MLKEM768' || {
	echo "probe: this OpenSSL has no ML-KEM; 3.5 or newer is needed: $(openssl version)" >&2
	exit 2
}

sni=(-noservername)
hs() { # host port [s_client args]
	local host=$1 port=$2
	shift 2
	timeout "$per" openssl s_client -connect "$host:$port" "${sni[@]}" "$@" </dev/null 2>&1
}

# "<version> <cipher>" of a handshake that got as far as a cipher. The version is the negotiated one:
# the "New," line names the version a cipher suite comes from, TLSv1.0 for a CBC-SHA suite under TLS 1.2.
took() {
	local out cipher version
	out=$(cat)
	cipher=$(printf '%s\n' "$out" | sed -n 's/^New, [^,]*, Cipher is \([A-Za-z0-9_-]*\)$/\1/p' | head -1)
	[ -n "$cipher" ] || return 0
	version=$(printf '%s\n' "$out" | sed -n 's/^ *Protocol *: *\(TLSv[0-9.]*\)$/\1/p' | head -1)
	[ -n "$version" ] || version=$(printf '%s\n' "$out" | sed -n 's/^New, \(TLSv[0-9.]*\), Cipher is .*$/\1/p' | head -1)
	[ -n "$version" ] && printf '%s %s\n' "$version" "$cipher"
}

# Whether the server asks the client for a certificate: none, requested or required.
# It is read off the handshake messages: a CertificateRequest means requested, and a fatal alert after the
# probe answered it without a certificate means required. In TLS 1.3 that alert comes after the client is
# done, so the connection is held open for a moment to receive it.
client_cert() { # host port
	local out
	out=$(sleep "$linger" | timeout "$per" openssl s_client -connect "$1:$2" "${sni[@]}" -groups "$every" -msg 2>&1)
	if ! printf '%s\n' "$out" | grep -q -E '^<<< .*, CertificateRequest$'; then
		echo none
	elif printf '%s\n' "$out" | sed -n '/^<<< .*, CertificateRequest$/,$p' | grep -q -E '^<<< .*, Alert .*, fatal '; then
		echo required
	else
		echo requested
	fi
}

group_of() {
	local out g
	out=$(cat)
	g=$(printf '%s\n' "$out" | sed -n 's/^Negotiated TLS1.3 group: \(.*\)$/\1/p' | grep -v '<NULL>' | head -1)
	# Before TLS 1.3, and for some groups, OpenSSL names the key instead: "X25519, 253 bits",
	# "ECDH, prime256v1, 256 bits", "DH, 2048 bits".
	[ -n "$g" ] || g=$(printf '%s\n' "$out" | sed -n 's/^\(Peer\|Server\) Temp Key: \(.*\)$/\2/p' | head -1 | awk -F', ' '
		$1 == "ECDH" { n = $2
			if (n == "prime256v1") n = "P-256"; else if (n == "secp384r1") n = "P-384"; else if (n == "secp521r1") n = "P-521"
			print n; next }
		$1 == "DH" { split($2, b, " "); print "ffdhe" b[1]; next }
		{ print $1 }')
	printf '%s' "$g"
}

cert_of() {
	local pem
	pem=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' | sed '/-----END CERTIFICATE-----/q')
	[ -n "$pem" ] || { echo null; return; }
	local text
	text=$(printf '%s\n' "$pem" | openssl x509 -noout -text 2>/dev/null) || { echo null; return; }
	jq -cn \
		--arg sig "$(printf '%s\n' "$text" | sed -n 's/^ *Signature Algorithm: //p' | head -1)" \
		--arg key "$(printf '%s\n' "$text" | sed -n 's/^ *Public Key Algorithm: //p' | head -1)" \
		--arg bits "$(printf '%s\n' "$text" | sed -n 's/^ *\(Public-Key\|RSA Public-Key\): (\([0-9]*\) bit.*$/\2/p' | head -1)" \
		--arg end "$(printf '%s\n' "$pem" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)" \
				--arg subject "$(printf '%s\n' "$pem" | openssl x509 -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject=//')" \
		--arg issuer "$(printf '%s\n' "$pem" | openssl x509 -noout -issuer -nameopt RFC2253 2>/dev/null | sed 's/^issuer=//')" \
		--arg nb "$(printf '%s\n' "$pem" | openssl x509 -noout -startdate -dateopt iso_8601 2>/dev/null | cut -d= -f2 | tr ' ' T)" \
		--arg na "$(printf '%s\n' "$pem" | openssl x509 -noout -enddate -dateopt iso_8601 2>/dev/null | cut -d= -f2 | tr ' ' T)" \
		'{signature: $sig, key: $key, bits: ($bits | tonumber? // null), not_after: $end,
		  subject: $subject, issuer: $issuer, not_before_iso: $nb, not_after_iso: $na}'
}

probe() {
	local name=$1 host=$2 port=$3 first tookv
	first=$(hs "$host" "$port" -groups "$modern")
	tookv=$(printf '%s\n' "$first" | took)
	if [ -z "$tookv" ]; then
		# A server that knows none of the four still speaks TLS: once more with every group the probe knows.
		first=$(hs "$host" "$port" -groups "$every")
		tookv=$(printf '%s\n' "$first" | took)
	fi
	if [ -z "$tookv" ]; then
		# No handshake. What the port is, is said only as far as its answer shows it:
		#   closed     nothing accepted the connection
		#   refused    it answered the hello with a TLS alert: it speaks TLS and did not accept this client,
		#              for one of the reasons a scan cannot remove (it wants a server name, a group or a
		#              version the probe did not offer)
		#   plaintext  it answered with bytes that are not TLS
		#   silent     it accepted the connection and sent nothing, or closed it: not known
		local state=silent alert=""
		if [ -z "$first" ] || printf '%s\n' "$first" | grep -q -E 'Connection refused|connect:errno|getaddrinfo|Name or service not known|No route to host'; then
			state=closed
		elif printf '%s\n' "$first" | grep -q -E 'SSL alert number|tls alert|tlsv1 alert|sslv3 alert'; then
			state=refused
			alert=$(printf '%s\n' "$first" | sed -n 's/.*SSL alert number \([0-9]*\).*/\1/p' | head -1)
		elif printf '%s\n' "$first" | grep -q -E 'wrong version number|packet length too long|record layer failure|http request|bad record type'; then
			state=plaintext
		fi
		jq -cn --arg t "$name" --arg h "$host" --argjson p "$port" --arg s "$state" --arg a "$alert" \
			'{target: $t, host: $h, port: $p, state: $s} + (if $a != "" then {alert: ($a | tonumber)} else {} end)'
		return
	fi
	local client
	client=$(client_cert "$host" "$port")
	local version=${tookv%% *} cipher=${tookv##* } group
	group=$(printf '%s\n' "$first" | group_of)
	local cert
	cert=$(hs "$host" "$port" -groups "$every" -showcerts | cert_of)

	local g ok_pq="" ok_classical="" versions=""
	for g in $pq_groups; do
		[ -n "$(hs "$host" "$port" -tls1_3 -groups "$g" | took)" ] && ok_pq="$ok_pq $g"
	done
	for g in $classical_groups; do
		[ -n "$(hs "$host" "$port" -tls1_3 -groups "$g" | took)" ] && ok_classical="$ok_classical $g"
	done
	[ -n "$ok_pq$ok_classical" ] && versions="1.3"
	[ -n "$(hs "$host" "$port" -tls1_2 -cipher 'ALL:@SECLEVEL=0' | took)" ] && versions="$versions 1.2"
	[ -n "$(hs "$host" "$port" -tls1_1 -cipher 'ALL:@SECLEVEL=0' | took)" ] && versions="$versions 1.1"
	[ -n "$(hs "$host" "$port" -tls1 -cipher 'ALL:@SECLEVEL=0' | took)" ] && versions="$versions 1.0"

	jq -cn --arg t "$name" --arg h "$host" --argjson p "$port" --arg v "${version#TLSv}" --arg c "$cipher" --arg g "$group" \
		--arg pq "$ok_pq" --arg cl "$ok_classical" --arg vs "$versions" --arg cc "$client" --argjson cert "${cert:-null}" '
		def words: split(" ") | map(select(. != ""));
		{target: $t, host: $h, port: $p, state: "tls",
		 modern_client_gets: {version: $v, cipher: $c, group: $g},
		 versions: ($vs | words), pq_groups: ($pq | words), classical_groups: ($cl | words),
		 client_certificate: $cc, certificate: $cert}'
}

while read -r name host port server _; do
	[ -n "${name:-}" ] || continue
	sni=(-noservername)
	case "${server:--}" in -) ;; *) sni=(-servername "$server") ;; esac
	if [ $(($(date +%s) - started)) -ge "$budget" ]; then
		jq -cn --arg t "$name" --arg h "$host" --argjson p "$port" '{target: $t, host: $h, port: $p, state: "not probed: out of time"}'
		continue
	fi
	probe "$name" "$host" "$port"
done
