package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

const (
	M_STATUS_CREATED  = "created"  // when a pool was just added
	M_STATUS_RUNNING  = "running"  // while pool is runnig
	M_STATUS_STOPPED  = "stopped"  // when working pool was stopped
	M_STATUS_CLONING  = "cloning"  // while kernel git repository is being clonned
	M_STATUS_BUILDING = "building" // while kernel image is being built
	M_STATUS_ERROR    = "error"    // when some error occured whle creating a new pool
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
	bzImage      *multipart.File
	vmlinux      *multipart.File
}

type CopyPoolInfo struct {
	name         string
	procs        int
	count        int
	cpu          int
	memory       int
	id 			 int
}

type PoolInfo struct {
	config           *mgrconfig.Config
	reporter         *report.Reporter
	pool             *vm.Pool
	vmStopChan       chan bool
	isWaitingCrashes bool
	crashChan        chan *report.Report
	status           string
	errorMessage     string
}

type Manager struct {
	analyzer      *Analyzer
	pools         map[int]*PoolInfo
	poolsCounter  int
	imagesCounter int
	target        *prog.Target
	workingDir    string
	loadedKernels map[string]string
	kernelsNumber map[string]int
	port          int
	executorBin   string
	runnerBin     string
	debug         bool
}

func NewManager(
	analyzer *Analyzer,
	target *prog.Target,
	workingDir string,
	port int,
	executorBin string,
	runnerBin string,
	debug bool,
) *Manager {
	if workingDir == "" {
		var err error
		workingDir, err = filepath.Abs(filepath.Dir(os.Args[0]))
		if err != nil {
			log.Fatalf("%v", err)
		}
		workingDir += "/kernels"
	}
	return &Manager{
		analyzer:      analyzer,
		pools:         make(map[int]*PoolInfo),
		poolsCounter:  0,
		imagesCounter: 0,
		target:        target,
		workingDir:    workingDir,
		loadedKernels: make(map[string]string),
		kernelsNumber: make(map[string]int),
		port:          port,
		executorBin:   executorBin,
		runnerBin:     runnerBin,
		debug:         debug,
	}
}

func NewPoolInfo() *PoolInfo {
	return &PoolInfo{
		vmStopChan:       make(chan bool),
		crashChan:        make(chan *report.Report),
		status:           M_STATUS_CREATED,
		errorMessage:     "",
		isWaitingCrashes: false,
	}
}

func (manager *Manager) runPool(poolID int) {
	pool := manager.pools[poolID]
	pool.status = M_STATUS_RUNNING

	vmsCount := pool.pool.Count()
	for vmID := range vmsCount {
		go manager.createInstance(pool, poolID, vmID)
	}
}

func (manager *Manager) stopPool(poolID int) {
	pool := manager.pools[poolID]
	pool.status = M_STATUS_STOPPED

	count := pool.pool.Count()
	for range count {
		pool.vmStopChan <- true
	}
}

// createInstancesFromPool starts vms of the given pool.
func (manager *Manager) createInstancesFromPool(pool *PoolInfo) {
	poolID := manager.addPool(pool)

	manager.runPool(poolID)
}

func (manager *Manager) addPool(pool *PoolInfo) int {
	pool.status = M_STATUS_CREATED
	poolID := manager.poolsCounter
	manager.poolsCounter++

	manager.pools[poolID] = pool
	return poolID
}

// createInstance starts a vm of the pool.
func (manager *Manager) createInstance(pool *PoolInfo, poolID, vmID int) {
	for {
		log.Logf(0, "Start vm: %d %d", poolID, vmID)
		shlogger.Logf("Start vm: %d %d", poolID, vmID)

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
			shlogger.Logf("vm %d execution: %v", vmKey(poolID, vmID), err)
			log.Fatalf("%v", err)
		}

		rep := instance.MonitorExecution(outc, errc, pool.reporter, vm.ExitTimeout)

		// TODO: save errors after vm crash
		if rep != nil {
			tasks := manager.analyzer.tasksQueue.getAllTasks(vmKey(poolID, vmID))
			for id, task := range tasks {
				shlogger.Logf("task %d: %+v", id, task)
				log.Logf(0, "task %d: %+v", id, task)
			}
			shlogger.Logf("vm %d crash report: %s", vmKey(poolID, vmID), rep.String())
			log.Logf(0, "vm %d crash report: %s\n", vmKey(poolID, vmID), rep.String())
		}

		// send crash report if we are waiting for it
		if pool.isWaitingCrashes {
			pool.crashChan <- rep
		}

		if !pool.isWaitingCrashes && rep != nil && !classfier.IsTrashError(rep.Title) {
			go manager.analyzer.findCrashProgram(poolID, vmID, rep.Title)
		}

		shlogger.Logf("reboot the VM in pool %d", poolID)
		log.Logf(0, "reboot the VM in pool %d", poolID)

		instance.Close()

		if pool.status == M_STATUS_STOPPED {
			log.Logf(0, "Finish vm: %d %d", poolID, vmID)
			break
		}
	}
}

type ManagerJSON struct {
	Pools         map[int]*PoolInfoJSON `json:"pools"`
	PoolsCounter  int                   `json:"poolsCounter"`
	ImagesCounter int                   `json:"imagesCounter"`
	LoadedKernels map[string]string     `json:"loadedKernels"`
	KernelsNumber map[string]int        `json:"KernelsNumber"`
}

type PoolInfoJSON struct {
	Status       string           `json:"status"`
	Procs        int              `json:"procs"`
	Type         string           `json:"type"`
	Count        int              `json:"count"`
	Name         string           `json:"name"`
	ErrorMessage string           `json:"errorMessage"`
	Config       mgrconfig.Config `json:"config" swaggerignore:"true"`
}

func (manager *Manager) JSON() ManagerJSON {
	data := ManagerJSON{
		Pools:         make(map[int]*PoolInfoJSON),
		PoolsCounter:  manager.poolsCounter,
		ImagesCounter: manager.imagesCounter,
		LoadedKernels: manager.loadedKernels,
		KernelsNumber: manager.kernelsNumber,
	}

	for id, pool := range manager.pools {
		var count int
		if pool.pool != nil {
			count = pool.pool.Count()
		} else {
			count = 0
		}
		poolJSON := &PoolInfoJSON{
			Status:       pool.status,
			Procs:        pool.config.Procs,
			Type:         pool.config.Type,
			Count:        count,
			Name:         pool.config.Name,
			ErrorMessage: pool.errorMessage,
			Config:       *pool.config,
		}
		data.Pools[id] = poolJSON
	}

	return data
}

// runAndMonitor executes certain command and prints execution logs.
func (manager *Manager) runAndMonitor(cmd *exec.Cmd) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		shlogger.Logf("error getting stdout pipe: %s", err.Error())
		return errors.New("error getting stdout pipe: " + err.Error())
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		shlogger.Logf("error getting stderr pipe: %s", err.Error())
		return errors.New("error getting stderr pipe: " + err.Error())
	}

	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			log.Logf(0, "[stdout] %s", scanner.Text())
			shlogger.Log("[stdout] " + scanner.Text())
		}
		close(stdoutDone)
	}()

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			log.Logf(0, "[stderr] %s", scanner.Text())
			shlogger.Log("[stderr] " + scanner.Text())
		}
		close(stderrDone)
	}()

	log.Logf(0, "Run command: %s", cmd.String())
	shlogger.Logf("Run command: %s", cmd.String())
	if err := cmd.Run(); err != nil {
		shlogger.Logf("Command run with error: %s", err.Error())
		return errors.New("Command run with error: " + err.Error())
	}

	<-stdoutDone
	<-stderrDone

	shlogger.Logf("Finish command: %s", cmd.String())
	log.Logf(0, "Finish command: %s", cmd.String())

	return err
}

// buildKernel clones kernel git repository and builds it's commit with certain config.
func (manager *Manager) buildKernel(link string, commit string, kernelConfig string, pool *PoolInfo) (string, string, error) {
	folder, ok := manager.loadedKernels[link]
	if !ok {
		pool.status = M_STATUS_CLONING
		folder = manager.workingDir + "/linux" + strconv.Itoa(len(manager.loadedKernels))
		manager.loadedKernels[link] = folder
		cmd := exec.Command("git", "clone", link, folder)
		log.Logf(0, cmd.String())
		shlogger.Log(cmd.String())
		cmd.Dir = manager.workingDir
		err := manager.runAndMonitor(cmd)
		if err != nil {
			return "", "", errors.New("error with cloning repository: " + err.Error())
		}
	}

	pool.status = M_STATUS_BUILDING
	cmd := exec.Command("git", "checkout", commit)
	cmd.Dir = folder
	err := manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with checkout in repository: " + err.Error())
	}

	number, ok := manager.kernelsNumber[folder]
	if !ok {
		manager.kernelsNumber[folder] = 0
		number = 0
	}
	manager.kernelsNumber[folder]++

	outputDirectory := "kernel" + strconv.Itoa(number)

	kernel := folder + "/" + outputDirectory

	log.Logf(0, "Kernel link: %s", kernel)
	shlogger.Logf("Kernel link: %s", kernel)

	cmd = exec.Command("make", "O="+outputDirectory, "defconfig")
	cmd.Dir = folder
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "O="+outputDirectory, "kvm_guest.config")
	cmd.Dir = folder
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}
	f, err := os.OpenFile(kernel+"/.config", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0664)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}
	_, err = f.WriteString(kernelConfig)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}
	if err = f.Close(); err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "O="+outputDirectory, "olddefconfig")
	cmd.Dir = folder
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "-j", "4", "O="+outputDirectory)
	cmd.Dir = folder
	err = manager.runAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error in building kernel: " + err.Error())
	}

	kernelImg := kernel + "/arch/x86/boot/bzImage"
	log.Logf(0, kernel)
	log.Logf(0, kernelImg)
	return kernel, kernelImg, nil
}

// createPool creates and starts a new pool. It builds a new kernel image with git repository and config and start vms.
func (manager *Manager) createPool(newPoolInfo *AddPoolInfo) error {
	log.Logf(0, "start create pool %s", newPoolInfo.name)
	basicPool := *manager.pools[0]
	pool := NewPoolInfo()
	poolID := manager.addPool(pool)

	configData, err := json.Marshal(*basicPool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return err
	}
	pool.config = config

	config.Name = newPoolInfo.name
	config.Procs = newPoolInfo.procs

	var kernel, kernelImg string
	if newPoolInfo.link != "" && newPoolInfo.commit != "" {
		kernel, kernelImg, err = manager.buildKernel(newPoolInfo.link, newPoolInfo.commit, newPoolInfo.kernelConfig, pool)
		if err != nil {
			pool.status = M_STATUS_ERROR
			pool.errorMessage = err.Error()
			return err
		}
	} else if newPoolInfo.bzImage != nil && newPoolInfo.vmlinux != nil {
		kernel = manager.workingDir + "/bzImages/image" + strconv.Itoa(manager.imagesCounter)
		manager.imagesCounter++
		kernelImg = kernel + "/bzImage"
		cmd := exec.Command("mkdir", "-p", kernel)
		err := manager.runAndMonitor(cmd)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("error creating kernel folder: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}

		f, err := os.OpenFile(kernelImg, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0664)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
		defer f.Close()

		_, err = io.Copy(f, *newPoolInfo.bzImage)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}

		fVm, err := os.OpenFile(kernel+"/vmlinux", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0664)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
		defer fVm.Close()

		_, err = io.Copy(fVm, *newPoolInfo.vmlinux)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
	} else {
		pool.status = M_STATUS_ERROR
		err = errors.New("not enough data for creating pool")
		pool.errorMessage = err.Error()
		return err
	}

	config.KernelObj = kernel
	config.KernelSrc = filepath.Dir(kernel)
	config.KernelBuildSrc = kernel

	var vmData map[string]interface{}
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to parse vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}

	vmData["count"] = newPoolInfo.count
	vmData["cpu"] = newPoolInfo.cpu
	vmData["mem"] = newPoolInfo.memory
	vmData["kernel"] = kernelImg

	vmJson, err := json.Marshal(vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, manager.debug)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create reporter for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	manager.runPool(poolID)

	return nil
}


func (manager *Manager) copyPool(newPoolInfo *CopyPoolInfo) error {
	copyingPool := manager.pools[newPoolInfo.id]

	pool := NewPoolInfo()
	poolID := manager.addPool(pool)

	configData, err := json.Marshal(*copyingPool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return err
	}
	pool.config = config

	config.Name = newPoolInfo.name
	config.Procs = newPoolInfo.procs

	var vmData map[string]interface{}
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to parse vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}

	vmData["count"] = newPoolInfo.count
	vmData["cpu"] = newPoolInfo.cpu
	vmData["mem"] = newPoolInfo.memory

	vmJson, err := json.Marshal(vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, manager.debug)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create reporter for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	manager.runPool(poolID)

	return nil
}