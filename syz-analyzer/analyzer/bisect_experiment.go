package main

import (
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/cmdrunner"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

const (
	BisectGood = "good"
	BisectBad  = "bad"
)

type BisectExperiment struct {
	analyzer     *Analyzer
	name         string
	category     string
	tasks        []Task
	programs     []*ProgramRepeat
	repeat       int
	targetError  string
	link         string
	goodCommit   string
	badCommit    string
	kernelConfig string
	pool         *PoolInfo
	poolID       int
	isRunning    bool
	results      []*BisectResult
	status       string
	isWaiting    bool
	dateAdded    string
	isFound      bool
	wg           sync.WaitGroup
	mu           sync.Mutex
}

type BisectResult struct {
	commit  string
	status  string
	message string
}

type BisectResultJSON struct {
	Commit  string `json:"commit"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

type BisectExperimentJSON struct {
	Name         string               `json:"name"`
	Category     string               `json:"category"`
	Status       string               `json:"status"`
	IsRunning    bool                 `json:"isRunning"`
	TargetError  string               `json:"targetError"`
	Results      []*BisectResultJSON  `json:"results"`
	Programs     []*ProgramRepeatJSON `json:"programs"`
	Repeat       int                  `json:"repeat"`
	Link         string               `json:"link"`
	BadCommit    string               `json:"badCommit"`
	GoodCommit   string               `json:"goodCommit"`
	KernelConfig string               `json:"kernelConfig"`
	Procs        int                  `json:"procs"`
	Count        int                  `json:"count"`
	DateAdded    string               `json:"dateAdded"`
}

func NewBisectExperiment(
	analyzer *Analyzer,
	name string,
	programs []*ProgramRepeat,
	repeat int,
	targetError string,
	link string,
	goodCommit string,
	badCommit string,
	kernelConfig string,
	procs int,
	count int,
	cpu int,
	memory int,
) (*BisectExperiment, error) {
	tasks := make([]Task, 0)
	var basicPool *PoolInfo
	for _, pool := range analyzer.manager.pools {
		basicPool = pool
		break
	}
	if basicPool == nil {
		return nil, errors.New("Pools list is empty. Any pool config should be given in program starting.")
	}
	pool := NewPoolInfo()
	poolID := analyzer.manager.addPool(pool)
	shlogger.Logf("pool <%s> was added", name)

	pool.category = poolBisect
	pool.status = MStatusTemporary

	configData, err := json.Marshal(*basicPool.config)
	if err != nil {
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return nil, err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = MStatusError
		pool.errorMessage = err.Error()
		return nil, err
	}
	pool.config = config

	config.Name = name
	config.Procs = procs

	var vmData map[string]any
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to parse vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}

	vmData["count"] = count
	vmData["cpu"] = cpu
	vmData["mem"] = memory

	vmJson, err := json.Marshal(vmData)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, analyzer.manager.debug)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = MStatusError
		err = errors.New("failed to create reporter for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}

	for _, data := range programs {
		task := Task{
			program:         data.program.prog,
			id:              name + ":" + ProgramHash(data.program.prog),
			experimentID:    name,
			localRepeat:     data.repeat,
			localRepeatBase: data.repeat,
			isInfinite:      repeat == -1,
			repeat:          repeat,
		}
		tasks = append(tasks, task)
	}

	return &BisectExperiment{
		analyzer:     analyzer,
		name:         name,
		category:     ExpBisect,
		kernelConfig: kernelConfig,
		tasks:        tasks,
		programs:     programs,
		repeat:       repeat,
		targetError:  targetError,
		link:         link,
		goodCommit:   goodCommit,
		badCommit:    badCommit,
		pool:         pool,
		poolID:       poolID,
		isRunning:    false,
		results:      make([]*BisectResult, 0),
		status:       "Created",
		isWaiting:    false,
		dateAdded:    currentTime(),
	}, nil
}

func (experiment *BisectExperiment) Type() string {
	return experiment.category
}

func (experiment *BisectExperiment) Run() {
	shlogger.Logf("Bisect experiment <%s> has been started", experiment.name)

	analyzer := experiment.analyzer
	manager := analyzer.manager

	folder, err := manager.cloneKernel(experiment.link)
	if err != nil {
		shlogger.Logf("%v", err)
		experiment.status = err.Error()
		experiment.isRunning = false
		return
	}

	cmd := exec.Command("git", "bisect", "start")
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		experiment.status = err.Error()
		experiment.isRunning = false
		return
	}

	cmd = exec.Command("git", "bisect", BisectBad, experiment.badCommit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		experiment.status = err.Error()
		experiment.isRunning = false
		return
	}

	cmd = exec.Command("git", "bisect", BisectGood, experiment.goodCommit)
	cmd.Dir = folder
	result, err := cmdrunner.RunAndGetOutput(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		experiment.status = err.Error()
		experiment.isRunning = false
		return
	}

	for {
		shlogger.Logf("Bisect %s: building a kernel...", experiment.name)
		kernel, kernelImg, err := manager.makeKernel(folder, experiment.kernelConfig)
		if err != nil {
			shlogger.Logf("[ERROR] can't make kernel: %v", err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}
		shlogger.Logf("Bisect %s: building the kernel is finished", experiment.name)
		pool := experiment.pool
		config := pool.config

		config.KernelObj = kernel
		config.KernelSrc = filepath.Dir(kernel)
		config.KernelBuildSrc = kernel

		var vmData map[string]any
		err = json.Unmarshal(config.VM, &vmData)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("failed to parse vm data: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}
		vmData["kernel"] = kernelImg

		vmJson, err := json.Marshal(vmData)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("failed to marshal vm data: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}
		config.VM = vmJson

		pool.pool, err = vm.Create(pool.config, manager.debug)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("failed to create vm for pool: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}
		pool.reporter, err = report.NewReporter(pool.config)
		if err != nil {
			pool.status = MStatusError
			err = errors.New("failed to create reporter for pool: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}

		vmCount := pool.pool.Count()
		tasksQueue := analyzer.tasksQueue
		analyzer.tasksQueueMu.Lock()
		for vmID := range vmCount {
			tasks := make([]Task, len(experiment.tasks))
			copy(tasks, experiment.tasks)
			tasksQueue.set(vmKey(experiment.poolID, vmID), nil)
			for _, task := range tasks {
				tasksQueue.push(vmKey(experiment.poolID, vmID), &task)
			}
		}
		analyzer.tasksQueueMu.Unlock()

		manager.runPool(experiment.poolID)
		experiment.pool.status = MStatusTemporary
		shlogger.Logf("Bisect %s: pool has been run", experiment.name)

		// Catch a target error from any vm
		experiment.wg = sync.WaitGroup{}
		experiment.isFound = false
		experiment.wg.Add(1)
		experiment.isWaiting = true

		go func() {
			for {
				experiment.mu.Lock()

				isEmpty := true
				for vmID := range vmCount {
					if !tasksQueue.isEmpty(vmKey(experiment.poolID, vmID)) {
						isEmpty = false
						break
					}
				}
				if !experiment.isWaiting {
					experiment.mu.Unlock()
					return
				}
				if isEmpty {
					experiment.isFound = false
					experiment.wg.Done()
					experiment.mu.Unlock()
					return
				}

				experiment.mu.Unlock()
				time.Sleep(10 * time.Second)
			}
		}()

		experiment.wg.Wait()
		experiment.mu.Lock()
		experiment.isWaiting = false
		experiment.mu.Unlock()

		// Clear tasks queue of vms
		for vmID := range vmCount {
			tasksQueue.set(vmKey(experiment.poolID, vmID), nil)
		}

		manager.stopPool(experiment.poolID)
		shlogger.Logf("Bisect %s: pool has been stopped", experiment.name)

		status := BisectGood
		if experiment.isFound {
			status = BisectBad
		}

		// Get current commit
		cmd = exec.Command("git", "rev-parse", "HEAD")
		cmd.Dir = folder
		commit, err := cmdrunner.RunAndGetOutput(cmd)
		if err != nil {
			shlogger.Logf("Bisect %s: can't get current commit %v", experiment.name, err)
			return
		}

		experiment.results = append(experiment.results, &BisectResult{
			commit:  commit,
			status:  status,
			message: result,
		})
		shlogger.Logf("Experiment <%s> commit %s is %s", experiment.name, commit, status)

		cmd = exec.Command("git", "bisect", status)
		cmd.Dir = folder
		result, err = cmdrunner.RunAndGetOutput(cmd)
		if err != nil {
			shlogger.Logf("Experiment %s, git bisect: %++v", experiment.name, err)
			experiment.status = err.Error()
			experiment.isRunning = false
			return
		}
		if strings.Contains(result, "is the first bad commit") {
			experiment.status = result
			experiment.results = append(experiment.results, &BisectResult{
				commit:  strings.Split(result, " ")[0],
				status:  "bad",
				message: result,
			})
			shlogger.Logf("Experiment %s, result: %s", experiment.name, result)
			break
		}
	}

	cmd = exec.Command("git", "bisect", "reset")
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		return
	}

	experiment.isRunning = false
}

func (experiment *BisectExperiment) Stop() {
	analyzer := experiment.analyzer

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, task := range experiment.tasks {
		if analyzer.tasksQueue.contains(task.id) {
			analyzer.tasksQueue.stop(task.id)
		}
	}

	log.Logf(0, "Experiment <%s> has been stopped", experiment.name)
	experiment.isRunning = false
}

func (experiment *BisectExperiment) ProcessResult(result *rpctypes.ProgramArgs) {
	experiment.mu.Lock()
	defer experiment.mu.Unlock()

	if !experiment.isWaiting {
		return
	}

	output := string(result.Error[:])
	isTarget := classfier.IsTargetError(&[]string{experiment.targetError}, output, "")
	if isTarget && !experiment.isFound {
		shlogger.Logf("Bisect %s: target error was found", experiment.name)
		experiment.isFound = true
		experiment.wg.Done()
	}
}

func (experiment *BisectExperiment) JSON() any {
	results := make([]*BisectResultJSON, 0)
	for _, result := range experiment.results {
		results = append(results, &BisectResultJSON{
			Commit:  result.commit,
			Status:  result.status,
			Message: result.message,
		})
	}

	programs := make([]*ProgramRepeatJSON, 0)
	for _, prog := range experiment.programs {
		programs = append(programs, &ProgramRepeatJSON{
			Program: &ProgramJSON{
				ID:        prog.program.id,
				Name:      prog.program.name,
				Prog:      string(prog.program.prog.Serialize()),
				DateAdded: prog.program.dateAdded,
			},
			Repeat: prog.repeat,
		})
	}

	return &BisectExperimentJSON{
		Name:         experiment.name,
		Category:     experiment.category,
		Status:       experiment.status,
		IsRunning:    experiment.isRunning,
		TargetError:  experiment.targetError,
		Results:      results,
		Programs:     programs,
		Repeat:       experiment.repeat,
		Link:         experiment.link,
		BadCommit:    experiment.badCommit,
		GoodCommit:   experiment.goodCommit,
		KernelConfig: experiment.kernelConfig,
		Procs:        experiment.pool.config.Procs,
		Count:        experiment.pool.pool.Count(),
		DateAdded:    experiment.dateAdded,
	}
}
