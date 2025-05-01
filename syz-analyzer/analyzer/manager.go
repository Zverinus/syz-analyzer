package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"mime/multipart"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/cmdrunner"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

const (
	MStatusCreated   = "created"   // when a pool was just added
	MStatusRunning   = "running"   // while pool is runnig
	MStatusStopped   = "stopped"   // when working pool was stopped
	MStatusCloning   = "cloning"   // while kernel git repository is being clonned
	MStatusBuilding  = "building"  // while kernel image is being built
	MStatusError     = "error"     // when some error occured whle creating a new pool
	MStatusTemporary = "temporary" // when create a pool for bisect experiment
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
	name   string
	procs  int
	count  int
	cpu    int
	memory int
	id     int
}

const (
	poolGit    = "git"
	poolFile   = "file"
	poolBisect = "bisect"
)

type PoolInfo struct {
	config           *mgrconfig.Config
	reporter         *report.Reporter
	pool             *vm.Pool
	vmStopChan       chan bool
	isWaitingCrashes bool
	crashChan        chan *report.Report
	status           string
	errorMessage     string
	lastRunTime      int64
	dateAdded        string
	category         string // git, bisect, file
	link             string
	commit           string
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
		status:           MStatusCreated,
		errorMessage:     "",
		isWaitingCrashes: false,
		dateAdded:        currentTime(),
	}
}

func (pool *PoolInfo) Copy() *PoolInfo {
	name := pool.config.Name
	newPool := NewPoolInfo()
	configData, err := json.Marshal(pool.config)
	if err != nil {
		log.Fatalf("failed to marshal config data for pool %s: %v", name, err)
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		log.Fatalf("failed to load config data for pool %s: %v", name, err)
	}
	newPool.config = config
	newPool.pool, err = vm.Create(config, false)
	if err != nil {
		log.Fatalf("failed to create vm for pool %s: %v", name, err)
	}
	newPool.reporter, err = report.NewReporter(config)
	if err != nil {
		log.Fatalf("failed to create reporter for pool %s: %v", name, err)
	}
	return newPool
}

func (manager *Manager) runPool(poolID int) {
	pool := manager.pools[poolID]
	pool.status = MStatusRunning

	vmsCount := pool.pool.Count()
	for vmID := range vmsCount {
		go manager.createInstance(pool, poolID, vmID)
	}

	go func() {
		pool.lastRunTime = time.Now().Unix()

		for {
			hasExperiments := false
			vmsCount := pool.pool.Count()

			manager.analyzer.tasksQueueMu.Lock()
			for vmID := range vmsCount {
				if !manager.analyzer.tasksQueue.isEmpty(vmKey(poolID, vmID)) {
					hasExperiments = true
					break
				}
			}
			manager.analyzer.tasksQueueMu.Unlock()

			if hasExperiments {
				pool.lastRunTime = time.Now().Unix()
			} else if (time.Now().Unix() - pool.lastRunTime) > 60 {
				break
			}

			time.Sleep(30 * time.Second)
		}

		manager.stopPool(poolID)
	}()
}

func (manager *Manager) stopPool(poolID int) {
	pool := manager.pools[poolID]

	if pool.status == MStatusRunning {
		count := pool.pool.Count()
		for range count {
			pool.vmStopChan <- true
		}
	}

	pool.status = MStatusStopped

	go func() {
		for {
			hasExperiments := false
			vmsCount := pool.pool.Count()

			manager.analyzer.tasksQueueMu.Lock()
			for vmID := range vmsCount {
				if !manager.analyzer.tasksQueue.isEmpty(vmKey(poolID, vmID)) {
					hasExperiments = true
					break
				}
			}
			manager.analyzer.tasksQueueMu.Unlock()

			if hasExperiments {
				break
			}

			time.Sleep(10 * time.Second)
		}

		manager.runPool(poolID)
	}()
}

func (manager *Manager) deletePool(poolID int) {
	pool := manager.pools[poolID]

	if pool.status == MStatusRunning {
		count := pool.pool.Count()
		for range count {
			pool.vmStopChan <- true
		}
	}

	delete(manager.pools, poolID)

	pool.status = MStatusStopped
}

// createInstancesFromPool starts vms of the given pool.
func (manager *Manager) createInstancesFromPool(pool *PoolInfo) {
	poolID := manager.addPool(pool)

	manager.runPool(poolID)
}

func (manager *Manager) addPool(pool *PoolInfo) int {
	pool.status = MStatusCreated
	poolID := manager.poolsCounter
	manager.poolsCounter++

	manager.pools[poolID] = pool
	return poolID
}

// createInstance starts a vm of the pool.
func (manager *Manager) createInstance(pool *PoolInfo, poolID, vmID int) {
	for {
		shlogger.Logf("Start vm: %s %d", pool.config.Name, vmID)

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
			shlogger.Logf("vm %s %d execution: %v", pool.config.Name, vmID, err)
		}

		rep := instance.MonitorExecution(outc, errc, pool.reporter, vm.ExitTimeout)

		// send crash report if we are waiting for it
		if pool.isWaitingCrashes {
			pool.crashChan <- rep
		}

		// TODO: temporary unused
		if !pool.isWaitingCrashes && rep != nil && !classfier.IsTrashError(rep.Title) {
			go manager.analyzer.findCrashProgram(poolID, vmID, rep.Title)
		}

		shlogger.Logf("reboot the VM in pool %s", pool.config.Name)

		instance.Close()

		if pool.status != MStatusRunning {
			log.Logf(0, "Finish vm: %s %d", pool.config.Name, vmID)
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
	DateAdded    string           `json:"dateAdded"`
	Category     string           `json:"сategory"`
	Link         string           `json:"link"`
	Commit       string           `json:"commit"`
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
		poolJSON := pool.JSON()

		data.Pools[id] = poolJSON
	}

	return data
}

func (pool *PoolInfo) JSON() *PoolInfoJSON {
	var count int
	if pool.pool != nil {
		count = pool.pool.Count()
	} else {
		count = 0
	}

	return &PoolInfoJSON{
		Status:       pool.status,
		Procs:        pool.config.Procs,
		Type:         pool.config.Type,
		Count:        count,
		Name:         pool.config.Name,
		ErrorMessage: pool.errorMessage,
		Config:       *pool.config,
		DateAdded:    pool.dateAdded,
		Category:     pool.category,
		Link:         pool.link,
		Commit:       pool.commit,
	}
}

// exists checks wheter folder exists
func (manager *Manager) exists(path string) bool {
	stat, err := os.Stat(path)
	if err == nil {
		return stat.IsDir()
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return false
}

// cloneKernel clones a new kernel repository via git and gives it folder
func (manager *Manager) cloneKernel(link string) (string, error) {
	// get current loaded kernels
	folder, ok := manager.loadedKernels[link]
	// if this kernel doesn't exist yet, clone it
	if !ok {
		folder = manager.workingDir + "/linux" + strconv.Itoa(len(manager.loadedKernels))

		// find empty folder, if expected folder is already exists
		for manager.exists(folder) {
			folder = manager.workingDir + "/linux" + strconv.Itoa(rand.IntN(1e5))
		}

		cmd := exec.Command("git", "clone", link, folder)
		cmd.Dir = manager.workingDir
		err := cmdrunner.RunAndMonitor(cmd)
		if err != nil {
			return "", errors.New("error with cloning repository: " + err.Error())
		}
		manager.loadedKernels[link] = folder
	}
	return folder, nil
}

// makeKernel builds os kernel with given config
func (manager *Manager) makeKernel(folder string, kernelConfig string) (string, string, error) {
	number, ok := manager.kernelsNumber[folder]
	if !ok {
		manager.kernelsNumber[folder] = 0
		number = 0
	}
	manager.kernelsNumber[folder]++

	outputDirectory := "kernel" + strconv.Itoa(number)

	kernel := folder + "/" + outputDirectory

	// find empty folder, if expected folder is already exists
	for manager.exists(kernel) {
		number++
		manager.kernelsNumber[folder]++
		outputDirectory = "kernel" + strconv.Itoa(number)
		kernel = folder + "/" + outputDirectory
	}

	shlogger.Logf("Kernel link: %s", kernel)

	cmd := exec.Command("make", "O="+outputDirectory, "defconfig")
	cmd.Dir = folder
	err := cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "O="+outputDirectory, "kvm_guest.config")
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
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
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with kernel make: " + err.Error())
	}

	cmd = exec.Command("make", "-j", "8", "O="+outputDirectory)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error in building kernel: " + err.Error())
	}

	kernelImg := kernel + "/arch/x86/boot/bzImage"

	fileInfo, err := os.Stat(kernelImg)
	if err != nil {
		return "", "", errors.New("error in getting bzImage stats: " + err.Error())
	}

	bzImageSize := fileInfo.Size() / 1048576
	shlogger.Logf("%s : bzImage with size %d MB is ready", kernelImg, bzImageSize)
	if fileInfo.Size()/1048576 <= 3 {
		return "", "", errors.New("bzImage is too small (" + strconv.FormatInt(bzImageSize, 10) + " MB). Something wrong happened")
	}

	return kernel, kernelImg, nil
}

// buildKernel clones kernel git repository and builds it's commit with certain config.
func (manager *Manager) buildKernel(link string, commit string, kernelConfig string, pool *PoolInfo) (string, string, error) {
	pool.status = MStatusCloning
	folder, err := manager.cloneKernel(link)
	if err != nil {
		return "", "", errors.New("error with cloning repository: " + err.Error())
	}

	pool.status = MStatusBuilding
	cmd := exec.Command("git", "checkout", commit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		return "", "", errors.New("error with checkout in repository: " + err.Error())
	}

	return manager.makeKernel(folder, kernelConfig)
}

// createPool creates and starts a new pool. It builds a new kernel image with git repository and config and start vms.
func (manager *Manager) createPool(newPoolInfo *AddPoolInfo) error {
	log.Logf(0, "start pool creation: %s", newPoolInfo.name)
	basicPool := *manager.pools[0]
	pool := NewPoolInfo()
	poolID := manager.addPool(pool)

	configData, err := json.Marshal(*basicPool.config)
	if err != nil {
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return err
	}
	pool.config = config

	config.Name = newPoolInfo.name
	config.Procs = newPoolInfo.procs

	var kernel, kernelImg string
	if newPoolInfo.link != "" && newPoolInfo.commit != "" {
		// create pool via git
		pool.category = poolGit
		pool.link = newPoolInfo.link
		pool.commit = newPoolInfo.commit
		kernel, kernelImg, err = manager.buildKernel(newPoolInfo.link, newPoolInfo.commit, newPoolInfo.kernelConfig, pool)
		if err != nil {
			pool.status = MStatusError
			pool.errorMessage = err.Error()
			return err
		}
	} else if newPoolInfo.bzImage != nil && newPoolInfo.vmlinux != nil {
		// create pool with bzImage and vmlinux files
		pool.category = poolFile
		kernel = manager.workingDir + "/bzImages/image" + strconv.Itoa(manager.imagesCounter)
		manager.imagesCounter++
		kernelImg = kernel + "/bzImage"
		err := os.MkdirAll(kernel, 0755)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("error creating kernel folder: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}

		f, err := os.OpenFile(kernelImg, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0664)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
		defer f.Close()

		_, err = io.Copy(f, *newPoolInfo.bzImage)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}

		fVm, err := os.OpenFile(kernel+"/vmlinux", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0664)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
		defer fVm.Close()

		_, err = io.Copy(fVm, *newPoolInfo.vmlinux)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("error creating bzImage: " + err.Error())
			pool.errorMessage = err.Error()
			return err
		}
	} else {
		pool.status = MStatusError
		err = errors.New("not enough data for creating pool")
		pool.errorMessage = err.Error()
		return err
	}

	config.KernelObj = kernel
	config.KernelSrc = filepath.Dir(kernel)
	config.KernelBuildSrc = kernel

	var vmData map[string]any
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = MStatusError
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
		pool.status = MStatusError
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, manager.debug)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = MStatusError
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
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return err
	}
	pool.config = config

	config.Name = newPoolInfo.name
	config.Procs = newPoolInfo.procs

	var vmData map[string]any
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to parse vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}

	vmData["count"] = newPoolInfo.count
	vmData["cpu"] = newPoolInfo.cpu
	vmData["mem"] = newPoolInfo.memory

	vmJson, err := json.Marshal(vmData)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, manager.debug)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to create reporter for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return err
	}
	manager.runPool(poolID)

	return nil
}

func (manager *Manager) getPool(poolID int) (*PoolInfoJSON, error) {
	if pool, ok := manager.pools[poolID]; ok {
		return pool.JSON(), nil
	}
	return nil, errors.New("pool with given id (" + strconv.Itoa(poolID) + ") doesn't exist")
}

func (manager *Manager) getBzImage(poolID int) (*os.File, error) {
	if _, ok := manager.pools[poolID]; ok {
		// path := pool.config.VM.Ma
		// file, err := os.Open()
	}
	return nil, errors.New("pool with given id (" + strconv.Itoa(poolID) + ") doesn't exist")
}
