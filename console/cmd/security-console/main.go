package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/stefano478/AEGIS/console/internal/admin"
	"github.com/stefano478/AEGIS/console/internal/config"
	"github.com/stefano478/AEGIS/console/internal/gateway"
	"github.com/stefano478/AEGIS/console/internal/mcp"
	"github.com/stefano478/AEGIS/console/internal/ui"
)

func main() {
	cfg, err := config.Load(os.Args[1:], os.Getenv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	adapter, err := admin.New(cfg.AdminProject, cfg.AdminSnapshot, cfg.AdminActor)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.ExportSnapshot != "" {
		if cfg.AdminProject == "" || cfg.AdminActor != "" {
			fmt.Fprintln(os.Stderr, "L’esportazione richiede -admin-project in sola lettura.")
			os.Exit(2)
		}
		if err := exportSnapshot(adapter, cfg.ExportSnapshot); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := ui.New(gateway.New(cfg.GatewayURL), mcp.New(cfg.GatewayURL)).SetAdmin(adapter).
		SetBenchmark(cfg.BenchmarkDir, cfg.BenchmarkResults, cfg.BenchmarkBaseline, cfg.BenchmarkEvidence).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Impossibile eseguire AEGIS Security Console (%v)\n", err)
		os.Exit(1)
	}
}

func exportSnapshot(adapter *admin.Adapter, path string) error {
	snapshot, err := adapter.Load(context.Background())
	if err != nil {
		return err
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(data, '\n'))
	return errors.Join(err, file.Close())
}
