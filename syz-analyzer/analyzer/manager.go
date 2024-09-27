package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/vm"
)

type PoolInfo struct {
	config   *mgrconfig.Config
	reporter *report.Reporter
	pool     *vm.Pool
}

type Manager struct {
	pools         map[int]*PoolInfo
	target        *prog.Target
	workingDir    string
	loadedKernels map[string]string
	vmStopChan    chan bool
	port          int
	executorBin   string
	runnerBin     string
}

func NewManager(
	target *prog.Target,
	workingDir string,
	port int,
	executorBin string,
	runnerBin string,
) *Manager {
	if workingDir == "" {
		var err error
		workingDir, err = filepath.Abs(filepath.Dir(os.Args[0]))
		if err != nil {
			log.Fatalf("%v", err)
		}
	}
	return &Manager{
		pools:         make(map[int]*PoolInfo),
		target:        target,
		workingDir:    workingDir,
		loadedKernels: make(map[string]string),
		vmStopChan:    make(chan bool),
		port:          port,
		executorBin:   executorBin,
		runnerBin:     runnerBin,
	}
}

func (manager *Manager) createPool(pool *PoolInfo) {
}

// TODO: finish build script
func (manager *Manager) buildKernel(link string, commit string) {
}

func (manager *Manager) createInstance(pool *PoolInfo, poolID, vmID int) {
	instance, err := pool.pool.Create(vmID)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer instance.Close()

	port, err := instance.Forward(manager.port)
	if err != nil {
		log.Fatalf("%v with port %s\n", err, port)
	}

	runnerBin, err := instance.Copy(manager.runnerBin)
	if err != nil {
		log.Fatalf("%v", err)
	}
	_, err = instance.Copy(manager.executorBin)
	if err != nil {
		log.Fatalf("%v", err)
	}

	// TODO: add new-env variable
	command := fmt.Sprintf("%s -os=%s -arch=%s -addr=%s -pool=%d -vm=%d", runnerBin, pool.config.TargetOS, pool.config.TargetArch, port, poolID, vmID)
	outc, errc, err := instance.Run(pool.config.Timeouts.VMRunningTime, manager.vmStopChan, command)
	if err != nil {
		log.Fatalf("%v", err)
	}

	rep := instance.MonitorExecution(outc, errc, pool.reporter, vm.ExitTimeout)

	// TODO: save errors after vm crash
	log.Logf(0, "%s ??\n?? %s !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n!! %s !!\n!! %+v", string(rep.Report), rep.GuiltyFile, rep.String(), rep)
	log.Logf(0, "reboot the VM in pool %d", poolID)
}
