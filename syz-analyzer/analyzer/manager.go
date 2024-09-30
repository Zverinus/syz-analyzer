package main

import (
	"fmt"
	"os"
	"os/exec"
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

// type KernelConfig struct{}

// type Kernel struct {
//   config *KernelConfig
//   commit *string
// }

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

func (manager *Manager) createInstancesFromPool(pool *PoolInfo) {
	poolID := len(manager.pools)

	vmsCount := pool.pool.Count()
	for vmID := 0; vmID < vmsCount; vmID++ {
		go manager.createInstance(pool, poolID, vmID)
	}
}

// TODO: finish build script
func (manager *Manager) buildKernel(link string, commit string) {
	folder, ok := manager.loadedKernels[link]
	if !ok {
		folder = "linux" + string(len(manager.loadedKernels))
		cmd := exec.Command("git", "clone", link, folder)
		cmd.Dir = manager.workingDir
		err := cmd.Run()
		if err != nil {
			log.Fatalf("Error with cloning repository: %v", err)
		}
		manager.loadedKernels[link] = folder

	}

	cmd := exec.Command("git", "checkout", commit)
	dir := manager.workingDir + "/" + folder
	cmd.Dir = dir
	err := cmd.Run()
	if err != nil {
		log.Fatalf("Error with checkout in repository: %v", err)
	}

	cmd = exec.Command("make", "defconfig")
	cmd.Dir = dir
	err = cmd.Run()
	if err != nil {
		log.Fatalf("%v", err)
	}

	cmd = exec.Command("make", "kvm_guest.config")
	cmd.Dir = dir
	err = cmd.Run()
	if err != nil {
		log.Fatalf("%v", err)
	}

	// TODO: edit default config

	cmd = exec.Command("make", "olddefconfig")
	cmd.Dir = dir
	err = cmd.Run()
	if err != nil {
		log.Fatalf("%v", err)
	}

	cmd = exec.Command("make", "-j", "'nproc'", "O=test")
	cmd.Dir = dir
	err = cmd.Run()
	if err != nil {
		log.Fatalf("Error in building kernel: %v", err)
	}
}

func (manager *Manager) createInstance(pool *PoolInfo, poolID, vmID int) {
	instance, err := pool.pool.Create(vmID)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer instance.Close()

	port, err := instance.Forward(manager.port)
	if err != nil {
		log.Fatalf("%v with port %s", err, port)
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
