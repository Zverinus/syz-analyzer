package main

import (
	"fmt"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

type ProgramRepeat struct {
	program *Program
	repeat  int
}

type Experiment struct {
	analyzer      *Analyzer
	name          string
	tasks         []Task
	pools         []int
	repeat        int
	algorithmFlag int
	isRunning     bool
}

const (
	ALGO_BASIC  int = 0x1
	ALGO_MUTATE int = 0x2
	ALGO_ALL    int = 0x3
)

func NewExperiment(analyzer *Analyzer, name string, programs []*ProgramRepeat, pools []int, repeat int, algorithmFlag int) *Experiment {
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

	return &Experiment{
		analyzer:      analyzer,
		name:          name,
		tasks:         tasks,
		pools:         pools,
		repeat:        repeat,
		algorithmFlag: algorithmFlag,
		isRunning:     false,
	}
}

func (experiment *Experiment) Run() {
	log.Logf(0, "Experiment %s has been started", experiment.name)
	experiment.isRunning = true

	analyzer := experiment.analyzer
	pools := analyzer.manager.pools

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, poolID := range experiment.pools {
		pool := pools[poolID]
		vmCount := pool.pool.Count()
		for vmID := 0; vmID < vmCount; vmID++ {
			tasks := make([]Task, len(experiment.tasks))
			copy(tasks, experiment.tasks)
			for _, task := range tasks {
				analyzer.tasksQueue.push(vmKey(poolID, vmID), &task)
				shlogger.Logf("queue %d: %++v", vmKey(poolID, vmID), analyzer.tasksQueue.queue[vmKey(poolID, vmID)])
			}
		}
	}
	shlogger.Logf("queue all: %++v", analyzer.tasksQueue.queue)
}

func (experiment *Experiment) Stop() {
	analyzer := experiment.analyzer
	pools := analyzer.manager.pools

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, poolID := range experiment.pools {
		pool := pools[poolID]
		vmCount := pool.pool.Count()
		for vmID := 0; vmID < vmCount; vmID++ {
			for _, task := range experiment.tasks {
				if analyzer.tasksQueue.contains(task.id) {
					analyzer.tasksQueue.stop(task.id)
				}
			}
		}
	}

	log.Logf(0, "Experiment %s has been stopped", experiment.name)
	experiment.isRunning = false
}
