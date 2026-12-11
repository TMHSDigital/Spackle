package cli

import (
	"os"
	"syscall"
)

// stopSignals are the signals that stop a long-running command through its
// cancel path, so sandbox containers are reaped and the run is ended. SIGTERM
// is what a cancelled CI job, docker stop, systemd and a closed Windows
// console send; trapping only os.Interrupt let those exit at once and leave
// containers running.
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}
