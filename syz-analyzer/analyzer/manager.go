package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/vm"
)

type AddPoolInfo struct {
	name         string
	link         string
	commit       string
	procs        int
	count        int
	cpu          int
	memory       int
	kernelConfig string
}

type PoolInfo struct {
	config           *mgrconfig.Config
	reporter         *report.Reporter
	pool             *vm.Pool
	vmStopChan       chan bool
	isWaitingCrashes bool
	crashChan        chan *report.Report
	isRunnig         bool
}

type Manager struct {
	analyzer      *Analyzer
	pools         map[int]*PoolInfo
	poolsCounter  int
	target        *prog.Target
	workingDir    string
	loadedKernels map[string]string
	kernelsNumber map[string]int
	port          int
	executorBin   string
	runnerBin     string
	sharedLogger  *SharedLogger
}

func NewManager(
	analyzer *Analyzer,
	target *prog.Target,
	workingDir string,
	port int,
	executorBin string,
	runnerBin string,
	sharedLogger *SharedLogger,
) *Manager {
	if workingDir == "" {
		var err error
		workingDir, err = filepath.Abs(filepath.Dir(os.Args[0]))
		if err != nil {
			log.Fatalf("%v", err)
		}
	}
	return &Manager{
		analyzer:      analyzer,
		pools:         make(map[int]*PoolInfo),
		poolsCounter:  0,
		target:        target,
		workingDir:    workingDir,
		loadedKernels: make(map[string]string),
		kernelsNumber: make(map[string]int),
		port:          port,
		executorBin:   executorBin,
		runnerBin:     runnerBin,
		sharedLogger:  sharedLogger,
	}
}

func NewPoolInfo() *PoolInfo {
	return &PoolInfo{
		vmStopChan:       make(chan bool),
		crashChan:        make(chan *report.Report),
		isRunnig:         false,
		isWaitingCrashes: false,
	}
}

func (manager *Manager) runPool(poolID int) {
	pool := manager.pools[poolID]
	pool.isRunnig = true

	vmsCount := pool.pool.Count()
	for vmID := 0; vmID < vmsCount; vmID++ {
		go manager.createInstance(pool, poolID, vmID)
	}
}

func (manager *Manager) stopPool(poolID int) {
	pool := manager.pools[poolID]
	pool.isRunnig = false

	count := pool.pool.Count()
	for i := 0; i < count; i++ {
		pool.vmStopChan <- true
	}
}

// createInstancesFromPool starts vms of the given pool.
func (manager *Manager) createInstancesFromPool(pool *PoolInfo) {
	poolID := manager.poolsCounter
	manager.poolsCounter++

	pool.isRunnig = true
	manager.pools[poolID] = pool

	vmsCount := pool.pool.Count()
	for vmID := 0; vmID < vmsCount; vmID++ {
		go manager.createInstance(pool, poolID, vmID)
	}
}

// createInstance starts a vm of the pool.
func (manager *Manager) createInstance(pool *PoolInfo, poolID, vmID int) {
	for {
		log.Logf(0, "Start vm: %d %d", poolID, vmID)
		manager.sharedLogger.writeMessage(fmt.Sprintf("Start vm: %d %d", poolID, vmID))

		instance, err := pool.pool.Create(vmID)
		if err != nil {
			log.Fatalf("%v", err)
		}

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
		outc, errc, err := instance.Run(pool.config.Timeouts.VMRunningTime, pool.vmStopChan, command)
		if err != nil {
			manager.sharedLogger.writeMessage(fmt.Sprintf("vm %d execution: %v", vmKey(poolID, vmID), err))
			log.Fatalf("%v", err)
		}

		rep := instance.MonitorExecution(outc, errc, pool.reporter, vm.ExitTimeout)

		// TODO: save errors after vm crash
		if rep != nil {
			tasks := manager.analyzer.tasksQueue.getAllTasks(vmKey(poolID, vmID))
			for id, task := range tasks {
				manager.sharedLogger.writeMessage(fmt.Sprintf("task %d: %+v", id, task))
				log.Logf(0, "task %d: %+v", id, task)
			}
			manager.sharedLogger.writeMessage(fmt.Sprintf("vm %d crash report: %s", vmKey(poolID, vmID), rep.String()))
			log.Logf(0, "vm %d crash report: %s\n", vmKey(poolID, vmID), rep.String())

		}

		// send crash report if we are waiting for it
		if pool.isWaitingCrashes {
			pool.crashChan <- rep
		}

		if !pool.isWaitingCrashes && rep != nil {
			go manager.analyzer.findCrashProgram(poolID, vmID, rep.Title)
		}

		manager.sharedLogger.writeMessage(fmt.Sprintf("reboot the VM in pool %d", poolID))
		log.Logf(0, "reboot the VM in pool %d", poolID)

		instance.Close()

		if !pool.isRunnig {
			log.Logf(0, "Finish vm: %d %d", poolID, vmID)
			break
		}
	}
}

type ManagerJSON struct {
	Pools map[int]*PoolInfoJSON `json:"pools"`
}

type PoolInfoJSON struct {
	IsRunning bool             `json:"isRunning"`
	Procs     int              `json:"procs"`
	Type      string           `json:"type"`
	Count     int              `json:"count"`
	Name      string           `json:"name"`
	Config    mgrconfig.Config `json:"config"`
}

func (manager *Manager) JSON() ManagerJSON {
	data := ManagerJSON{Pools: make(map[int]*PoolInfoJSON)}

	for id, pool := range manager.pools {
		poolJSON := &PoolInfoJSON{
			IsRunning: pool.isRunnig,
			Procs:     pool.config.Procs,
			Type:      pool.config.Type,
			Count:     pool.pool.Count(),
			Name:      pool.config.Name,
			Config:    *pool.config,
		}
		data.Pools[id] = poolJSON
	}

	return data
}

// runAndMonitor executes certain command and prints execution logs.
func (manager *Manager) runAndMonitor(cmd *exec.Cmd) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		manager.sharedLogger.writeMessage(fmt.Sprintf("Error getting stdout pipe: " + err.Error()))
		return errors.New("Error getting stdout pipe: " + err.Error())
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		manager.sharedLogger.writeMessage(fmt.Sprintf("Error getting stderr pipe: " + err.Error()))
		return errors.New("Error getting stderr pipe: " + err.Error())
	}

	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			log.Logf(0, "[stdout] %s", scanner.Text())
			manager.sharedLogger.writeMessage("[stdout] " + scanner.Text())
		}
		close(stdoutDone)
	}()

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			log.Logf(0, "[stderr] %s", scanner.Text())
			manager.sharedLogger.writeMessage("[stderr] " + scanner.Text())
		}
		close(stderrDone)
	}()

	log.Logf(0, "Run command: %s", cmd.String())
	manager.sharedLogger.writeMessage(fmt.Sprintf("Run command: %s", cmd.String()))
	if err := cmd.Run(); err != nil {
		manager.sharedLogger.writeMessage(fmt.Sprintf("Command run with error: " + err.Error()))
		return errors.New("Command run with error: " + err.Error())
	}

	<-stdoutDone
	<-stderrDone

	manager.sharedLogger.writeMessage(fmt.Sprintf("Finish command: %s", cmd.String()))
	log.Logf(0, "Finish command: %s", cmd.String())

	return err
}

// buildKernel clones kernel git repository and builds it's commit with certain config.
func (manager *Manager) buildKernel(link string, commit string, kernelConfig string) (string, string, error) {
	folder, ok := manager.loadedKernels[link]
	if !ok {
		folder = "linux" + strconv.Itoa(len(manager.loadedKernels))
		manager.loadedKernels[link] = folder
		cmd := exec.Command("git", "clone", link, folder)
		log.Logf(0, cmd.String())
		manager.sharedLogger.writeMessage(cmd.String())
		cmd.Dir = manager.workingDir
		err := manager.runAndMonitor(cmd)
		if err != nil {
			return "", "", errors.New("Error with cloning repository: " + err.Error())
		}
	}

	cmd := exec.Command("git", "checkout", commit)
	dir := manager.workingDir + "/" + folder
	log.Logf(0, dir)
	manager.sharedLogger.writeMessage(dir)
	cmd.Dir = dir
	err := manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("Error with checkout in repository: " + err.Error())
	}

	number, ok := manager.kernelsNumber[folder]
	if !ok {
		manager.kernelsNumber[folder] = 0
		number = 0
	}
	manager.kernelsNumber[folder]++

	outputDirectory := "kernel" + strconv.Itoa(number)

	kernel := dir + "/" + outputDirectory

	log.Logf(0, "Kernel link: %s", kernel)
	manager.sharedLogger.writeMessage(fmt.Sprintf("Kernel link: %s", kernel))
	cmd = exec.Command("make", "O="+outputDirectory, "defconfig")
	cmd.Dir = dir
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "O="+outputDirectory, "kvm_guest.config")
	cmd.Dir = dir
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}

	f, err := os.OpenFile(kernel+"/.config", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}
	_, err = f.WriteString(kernelConfig)
	if err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}
	if err := f.Close(); err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "O="+outputDirectory, "olddefconfig")
	cmd.Dir = dir
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("Error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "-j", "8", "O="+outputDirectory)
	cmd.Dir = dir
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("Error in building kernel: " + err.Error())
	}

	kernelImg := kernel + "/arch/x86/boot/bzImage"

	return kernel, kernelImg, nil
}

// createPool creates and starts a new pool. It builds a new kernel image with git repository and config and start vms.
func (manager *Manager) createPool(newPoolInfo *AddPoolInfo) error {
	pool := *manager.pools[0]
	config := *pool.config

	kernel, kernelImg, err := manager.buildKernel(newPoolInfo.link, newPoolInfo.commit, newPoolInfo.kernelConfig)

	if err != nil {
		return err
	}

	config.Name = newPoolInfo.name
	config.Procs = newPoolInfo.procs
	config.KernelObj = kernel

	var vmData map[string]interface{}
	_ = json.Unmarshal(config.VM, &vmData)

	vmData["count"] = newPoolInfo.count
	vmData["cpu"] = newPoolInfo.cpu
	vmData["mem"] = newPoolInfo.memory
	vmData["kernel"] = kernelImg

	vmJson, _ := json.Marshal(vmData)
	config.VM = vmJson

	pool.config = &config

	pool.pool, _ = vm.Create(pool.config, false)
	pool.reporter, _ = report.NewReporter(pool.config)
	manager.createInstancesFromPool(&pool)

	return nil
}
