package main

import (
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/syz-analyzer/cmdrunner"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

type BisectExperiment struct {
	analyzer     *Analyzer
	name         string
	tasks        []Task
	programs     []*ProgramRepeat
	repeat       int
	errMessage   string
	link         string
	goodCommit   string
	badCommit    string
	kernelConfig string
	pool         *PoolInfo
	poolID       int
	result       string
	isRunning    bool
}

func NewBisectExperiment(
	analyzer *Analyzer,
	name string,
	programs []*ProgramRepeat,
	repeat int,
	errMessage string,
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
	basicPool := *analyzer.manager.pools[0]
	pool := NewPoolInfo()
	poolID := analyzer.manager.addPool(pool)

	configData, err := json.Marshal(*basicPool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return nil, err
	}
	config, err := mgrconfig.LoadData(configData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		pool.errorMessage = err.Error()
		return nil, err
	}
	pool.config = config

	config.Name = name
	config.Procs = procs

	var vmData map[string]interface{}
	err = json.Unmarshal(config.VM, &vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to parse vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}

	vmData["count"] = count
	vmData["cpu"] = cpu
	vmData["mem"] = memory

	vmJson, err := json.Marshal(vmData)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to marshal vm data: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}
	config.VM = vmJson

	pool.pool, err = vm.Create(pool.config, analyzer.manager.debug)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create vm for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}
	pool.reporter, err = report.NewReporter(pool.config)
	if err != nil {
		pool.status = M_STATUS_ERROR
		err = errors.New("failed to create reporter for pool: " + err.Error())
		pool.errorMessage = err.Error()
		return nil, err
	}

	for _, data := range programs {
		task := Task{
			program:         data.program.prog,
			id:              name + ":" + data.program.name,
			experimentID:    name,
			localRepeat:     data.repeat,
			localRepeatBase: data.repeat,
			isInfinite:      repeat == -1,
			repeat:          repeat,
		}
		tasks = append(tasks, task)
	}

	return &BisectExperiment{
		analyzer:   analyzer,
		name:       name,
		tasks:      tasks,
		programs:   programs,
		repeat:     repeat,
		errMessage: errMessage,
		link:       link,
		goodCommit: goodCommit,
		badCommit:  badCommit,
		pool:       pool,
		poolID:     poolID,
		isRunning:  false,
	}, nil
}

func (experiment *BisectExperiment) Name() string {
	return experiment.name
}

func (*BisectExperiment) Type() string {
	return "bisect"
}

func (experiment *BisectExperiment) Run() {
	analyzer := experiment.analyzer
	statistics := analyzer.statistics
	manager := analyzer.manager

	folder, err := manager.cloneKernel(experiment.link)
	if err != nil {
		shlogger.Logf("%v", err)
		return
	}

	cmd := exec.Command("git", "bisect", "start")
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		return
	}

	cmd = exec.Command("git", "bisect", "bad", experiment.badCommit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		return
	}

	cmd = exec.Command("git", "bisect", "good", experiment.goodCommit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		shlogger.Logf("%v", err)
		return
	}

	for {
		kernel, kernelImg, err := manager.makeKernel(folder, experiment.kernelConfig)
		if err != nil {
			shlogger.Logf("[ERROR] can't make kernel: %v", err)
			return
		}
		pool := experiment.pool
		config := pool.config

		config.KernelObj = kernel
		config.KernelSrc = filepath.Dir(kernel)
		config.KernelBuildSrc = kernel

		var vmData map[string]interface{}
		err = json.Unmarshal(config.VM, &vmData)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("failed to parse vm data: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			return
		}
		vmData["kernel"] = kernelImg

		vmJson, err := json.Marshal(vmData)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("failed to marshal vm data: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			return
		}
		config.VM = vmJson

		pool.pool, err = vm.Create(pool.config, manager.debug)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("failed to create vm for pool: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			return
		}
		pool.reporter, err = report.NewReporter(pool.config)
		if err != nil {
			pool.status = M_STATUS_ERROR
			err = errors.New("failed to create reporter for pool: " + err.Error())
			pool.errorMessage = err.Error()
			shlogger.Logf("%v", err)
			return
		}

		statistics.deleteExperiment(experiment.name)
		statistics.addExperiment(experiment.name, experiment.programs, []int{experiment.poolID}, experiment.repeat, 0)

		vmCount := pool.pool.Count()
		tasksQueue := analyzer.tasksQueue
		analyzer.tasksQueueMu.Lock()
		for vmID := range vmCount {
			tasks := make([]Task, len(experiment.tasks))
			copy(tasks, experiment.tasks)
			for _, task := range tasks {
				tasksQueue.set(vmKey(experiment.poolID, vmID), nil)
				tasksQueue.push(vmKey(experiment.poolID, vmID), &task)
			}
		}
		analyzer.tasksQueueMu.Unlock()

		manager.runPool(experiment.poolID)
		for {
			isFinished := true
			for vmID := range vmCount {
				if !tasksQueue.isEmpty(vmKey(experiment.poolID, vmID)) {
					isFinished = false
					break
				}
			}
			if isFinished {
				break
			} else {
				time.Sleep(10 * time.Second)
			}
		}
		manager.stopPool(experiment.poolID)
		experimentResult := statistics.results[experiment.name]
		status := "good"
		if experimentResult.errors[Hash(experiment.errMessage)] != nil {
			status = "bad"
		}
		cmd = exec.Command("git", "bisect", status)
		cmd.Dir = folder
		result, err := cmdrunner.RunAndGetOutput(cmd)
		if err != nil {
			shlogger.Logf("%v", err)
			return
		}
		if !strings.Contains(result, "Bisecting:") {
			experiment.result = result
			shlogger.Logf("Experiment " + experimentResult.name + " result: " + result)
			experiment.isRunning = false
			break
		}

	}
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

	log.Logf(0, "Experiment %s has been stopped", experiment.name)
	experiment.isRunning = false
}
