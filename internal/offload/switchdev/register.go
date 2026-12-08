package switchdev

import (
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/config"
)

func init() {
	p, err := Profile(nil)
	if err != nil {
		panic(err)
	}
	config.RegisterOffloadProfile(p, checkRouter)
}

// checkRouter refuses every router: offload_aware reads only RouterOS
// routers, and nothing starts Poll for this profile. A config that selects it
// would otherwise start a RouterOS reader for a Linux host.
func checkRouter(config.OffloadRouter) error {
	return fmt.Errorf("profile %s is not read by offload_aware yet: Poll and Assess in internal/offload/switchdev are not started by the controller", ID)
}
