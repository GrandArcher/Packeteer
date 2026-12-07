package aristaeos

import "github.com/GrandArcher/Packeteer/internal/config"

func init() {
	for _, m := range []Model{Model7280R, Model7050X} {
		p, err := Profile(m, nil)
		if err != nil {
			panic(err)
		}
		// No router check: the profile has no login in the config, and at
		// Report the config refuses it before any router is opened.
		config.RegisterOffloadProfile(p, nil)
	}
}
