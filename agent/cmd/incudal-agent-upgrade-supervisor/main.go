package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"runtime"
	"time"

	"incudal-agent/internal/config"
	"incudal-agent/internal/upgrade"
)

func main() {
	// This companion has no agent/customer startup hooks and never executes a
	// candidate as a helper. Its only mutable scope is the fixed agent binary,
	// fixed upgrade journal and fixed agent service.
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		log.Fatal("upgrade supervisor requires Linux root")
	}
	if len(os.Args) == 2 && os.Args[1] == "--probe" {
		// Probing the separately pinned installed helper needs no host secret or
		// agent config. Preparation/execution below still require the real config.
		registration, err := (&upgrade.Runner{}).ProbeSupervisor()
		if err != nil {
			log.Fatal("trusted upgrade supervisor probe failed")
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"protocol": registration.Protocol, "version": registration.Version, "architecture": registration.Architecture, "sha256": registration.SHA256, "ready": true})
		return
	}
	cfg, err := config.Load(upgrade.AgentConfigPath)
	if err != nil {
		log.Fatal("upgrade supervisor configuration unavailable")
	}
	runner := upgrade.DefaultRunner(cfg)
	if len(os.Args) == 3 && os.Args[1] == "--prepare" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if err := runner.PrepareFile(ctx, os.Args[2]); err != nil {
			log.Fatal("supervised upgrade preparation rejected; inspect private upgrade journal")
		}
		log.Print("trusted supervisor handoff accepted; activation pending")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--run" {
		if err := runner.RunSupervisor(context.Background()); err != nil {
			log.Fatal("supervised upgrade did not commit; inspect private upgrade journal")
		}
		return
	}
	log.Fatal("usage: incudal-agent-upgrade-supervisor --probe | --run | --prepare <private-request.json>")
}
