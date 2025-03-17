package main

import (
	"fmt"

	"github.com/google/syzkaller/pkg/log"
)

type ProgramRepeat struct {
	program *Program
	repeat  int
}

type Experiment interface {
	Name() string
	Type() string
	Run()
	Stop()
	JSON() any
}

const (
	ALGO_BASIC  int = 0x1
	ALGO_MUTATE int = 0x2
	ALGO_ALL    int = 0x3
)

const (
	EXP_BASIC  string = "basic"
	EXP_BISECT string = "bisect"
)

type BasicExperiment struct {
	analyzer      *Analyzer
	name          string
	category      string
	tasks         []Task
	pools         []int
	targetErrors  []string
	repeat        int
	algorithmFlag int
	isRunning     bool
}

func NewExperiment(analyzer *Analyzer, name string, programs []*ProgramRepeat, pools []int, targetErrors []string, repeat int, algorithmFlag int) *BasicExperiment {
	tasks := make([]Task, 0)

	for _, data := range programs {
		if algorithmFlag&ALGO_BASIC != 0 {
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
		if algorithmFlag&ALGO_MUTATE != 0 {
			for i := range 10 {
				task := Task{
					program:         analyzer.Mutate(data.program).prog,
					id:              name + ":" + data.program.name + "-mutated-" + fmt.Sprint(i),
					experimentID:    name,
					localRepeat:     data.repeat,
					localRepeatBase: data.repeat,
					isInfinite:      repeat == -1,
					repeat:          repeat,
				}
				tasks = append(tasks, task)
			}
		}
	}

	return &BasicExperiment{
		analyzer:      analyzer,
		name:          name,
		category:      EXP_BASIC,
		tasks:         tasks,
		pools:         pools,
		targetErrors:  targetErrors,
		repeat:        repeat,
		algorithmFlag: algorithmFlag,
		isRunning:     false,
	}
}

func (experiment *BasicExperiment) Name() string {
	return experiment.name
}

func (experiment *BasicExperiment) Type() string {
	return experiment.category
}

func (experiment *BasicExperiment) Run() {
	log.Logf(0, "Experiment %s has been started", experiment.name)
	experiment.isRunning = true

	analyzer := experiment.analyzer
	pools := analyzer.manager.pools

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, poolID := range experiment.pools {
		pool := pools[poolID]
		vmCount := pool.pool.Count()
		for vmID := range vmCount {
			tasks := make([]Task, len(experiment.tasks))
			copy(tasks, experiment.tasks)
			for _, task := range tasks {
				analyzer.tasksQueue.push(vmKey(poolID, vmID), &task)
			}
		}
	}
}

func (experiment *BasicExperiment) Stop() {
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

func (experiment *BasicExperiment) JSON() any {
	return nil
}
