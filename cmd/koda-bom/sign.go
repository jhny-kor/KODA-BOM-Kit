package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/resultsign"
)

func signOrVerify(command string, args []string) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	input := flags.String("input", "", "local collection directory")
	keyName, help := "private-key", "external Ed25519 PKCS#8 PEM private key"
	if command == "verify" {
		keyName, help = "public-key", "trusted external Ed25519 SPKI PEM public key"
	}
	key := flags.String(keyName, "", help)
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *input == "" || *key == "" {
		flags.Usage()
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if command == "sign" {
		signer, err := resultsign.CurrentCollector(ctx, version)
		if err == nil {
			err = resultsign.Sign(ctx, *input, *key, signer)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sign:", err)
			return 2
		}
		fmt.Println(filepath.Join(*input, resultsign.SignatureFilename))
		return 0
	}
	evidence, err := resultsign.Verify(ctx, *input, *key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify:", err)
		return 2
	}
	result := struct {
		Status string `json:"status"`
		resultsign.Payload
	}{Status: "verified", Payload: evidence}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		return 2
	}
	return 0
}

func baseToolInfo() toolInfo {
	return toolInfo{Version: version, Revision: revision, BuiltAt: builtAt, SyftVersion: collect.SyftVersion}
}

func collectionToolInfo(ctx context.Context) (toolInfo, []model.Issue) {
	tool := baseToolInfo()
	observed, err := resultsign.CurrentCollector(ctx, version)
	if err != nil {
		return tool, []model.Issue{{Collector: "tool-identity", Status: "not_observed", Code: "collector_executable_hash_unavailable",
			Message: "collector executable SHA-256 unavailable"}}
	}
	tool.ExecutableSHA256 = observed.ExecutableSHA256
	return tool, nil
}
