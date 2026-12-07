package junosmx

import (
	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
)

func init() {
	for _, build := range []func() (offload.Profile, error){MXProfile, PTXProfile} {
		p, err := build()
		if err != nil {
			panic(err)
		}
		// No router check: the profiles have no login in the config, and at
		// Report the config refuses them before any router is opened.
		config.RegisterOffloadProfile(p, nil)
	}
}
