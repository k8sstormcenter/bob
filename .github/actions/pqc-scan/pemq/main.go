// Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0; see LICENSE.
// All trademarks are expressly reserved.

// pemq runs one PxL script on a standalone PEM and prints the rows as JSON lines.
//
//	pemq -addr 127.0.0.1:50305 -token-file token -script handshakes.pxl
//
// The PEM's direct query port speaks TLS with a certificate it makes for itself at start, so the certificate
// is not verified; the address is the node's own. The caller is known by a Kubernetes service account token.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"px.dev/pxapi/proto/vizierpb"
)

// wire encodes and decodes the API's messages with the methods generated for them. They are gogo-protobuf
// types, which the default codec of current gRPC handles only through a compatibility layer.
type wire struct{}

func (wire) Name() string { return "proto" }

func (wire) Marshal(v any) ([]byte, error) {
	m, ok := v.(interface{ Marshal() ([]byte, error) })
	if !ok {
		return nil, fmt.Errorf("cannot encode %T", v)
	}
	return m.Marshal()
}

func (wire) Unmarshal(b []byte, v any) error {
	m, ok := v.(interface{ Unmarshal([]byte) error })
	if !ok {
		return fmt.Errorf("cannot decode %T", v)
	}
	return m.Unmarshal(b)
}

func column(c *vizierpb.Column, row int) any {
	switch d := c.ColData.(type) {
	case *vizierpb.Column_StringData:
		return string(d.StringData.Data[row])
	case *vizierpb.Column_Int64Data:
		return d.Int64Data.Data[row]
	case *vizierpb.Column_Time64NsData:
		return time.Unix(0, d.Time64NsData.Data[row]).UTC().Format(time.RFC3339Nano)
	case *vizierpb.Column_BooleanData:
		return d.BooleanData.Data[row]
	case *vizierpb.Column_Float64Data:
		return d.Float64Data.Data[row]
	case *vizierpb.Column_Uint128Data:
		u := d.Uint128Data.Data[row]
		return fmt.Sprintf("%d:%d", u.High, u.Low)
	}
	return nil
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:50305", "direct query address of the PEM")
	tokenFile := flag.String("token-file", "", "file with the service account token")
	scriptFile := flag.String("script", "", "PxL script")
	wait := flag.Duration("timeout", 2*time.Minute, "time limit of the query")
	flag.Parse()
	script, err := os.ReadFile(*scriptFile)
	if err != nil {
		return err
	}
	tok, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	// The certificate is made by the PEM at start and signed by nobody; see the comment at the top.
	creds := credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec
	cc, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(creds), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20), grpc.ForceCodec(wire{})))
	if err != nil {
		return err
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+strings.TrimSpace(string(tok)))
	stream, err := vizierpb.NewVizierServiceClient(cc).ExecuteScript(ctx, &vizierpb.ExecuteScriptRequest{QueryStr: string(script)})
	if err != nil {
		return err
	}
	names := map[string][]string{}
	out := json.NewEncoder(os.Stdout)
	rows := 0
	for {
		resp, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if st := resp.GetStatus(); st != nil && st.Code != 0 {
			return fmt.Errorf("the PEM refused the script: code %d: %s", st.Code, st.Message)
		}
		if md := resp.GetMetaData(); md != nil {
			var cols []string
			for _, c := range md.GetRelation().GetColumns() {
				cols = append(cols, c.ColumnName)
			}
			names[md.ID] = cols
		}
		b := resp.GetData().GetBatch()
		if b == nil {
			continue
		}
		cols := names[b.TableID]
		for r := 0; r < int(b.NumRows); r++ {
			row := map[string]any{}
			for i, c := range b.Cols {
				if i < len(cols) {
					row[cols[i]] = column(c, r)
				}
			}
			if err := out.Encode(row); err != nil {
				return err
			}
			rows++
		}
	}
	fmt.Fprintf(os.Stderr, "pemq: %d rows\n", rows)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pemq:", err)
		os.Exit(1)
	}
}
