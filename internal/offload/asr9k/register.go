package asr9k

import (
	"github.com/GrandArcher/Packeteer/internal/config"
)

func init() {
	p, err := Profile(Options{}, nil)
	if err != nil {
		panic(err)
	}
	// No router check: the profile has no login in the config, and at Report
	// the config refuses it before any router is opened.
	config.RegisterOffloadProfile(p, nil)
}
