package main

import (
	"errors"
	"fmt"
	"math/rand"
	"sync"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

type Program struct {
	name string
	prog *prog.Prog
}

type ProgramJSON struct {
	Name string `json:"name"`
	Prog string `json:"prog"`
}

type Analyzer struct {
	server       *RPCServer
	manager      *Manager
	programs_old map[string]*prog.Prog
	target       *prog.Target
	addr         string
	runnerBin    string
	executorBin  string
	statistics   *Statistics
	tasksQueue   *TasksQueue
	tasksQueueMu sync.Mutex

	programs    map[string]*Program
	experiments map[string]*Experiment
}

// initialiseStatistics creates Statistics object.
func (analyzer *Analyzer) initialiseStatistics(flagData string, update int) {
	// TODO: Rewrite pools info in statistics
	analyzer.statistics = NewStatistics(flagData, &analyzer.programs, update)
}

// initialiseInstances initialises all virtual machines.
func (analyzer *Analyzer) initialiseInstances(pools map[int]*PoolInfo) {
	for _, pool := range pools {
		analyzer.manager.createInstancesFromPool(pool)
	}
}

// AddTasks adds list of programs to every virtual machine.
func (analyzer *Analyzer) AddTasks(programs []*prog.Prog, name string, repeat int) {
	for _, program := range programs {
		programID := ProgramHash(program)
		analyzer.programs_old[programID] = program
	}

	// TEMPORARY
	// for poolID, pool := range analyzer.manager.pools {
	// 	count := pool.pool.Count()
	// 	for vmID := 0; vmID < count; vmID++ {
	// 		analyzer.AddTasksByID(vmKey(poolID, vmID), programs, name, repeat)
	// 	}
	// }
}

// AddTasksByID adds list of programs to the certain virtual machine.
func (analyzer *Analyzer) AddTasksByID(vmID int, programs []*prog.Prog, name string, repeat int) {
	// analyzer.tasksQueueMu.Lock()
	// defer analyzer.tasksQueueMu.Unlock()

	// for _, program := range programs {
	// 	hash := ProgramHash(program)
	// 	analyzer.statistics.createTask(hash, program, name)
	// 	if !analyzer.tasksQueue.contains(hash) {
	// 		analyzer.tasksQueue.push(vmID, &Task{
	// 			program:    program,
	// 			id:         hash,
	// 			isInfinite: repeat == InfinityFlag,
	// 			repeat:     repeat,
	// 		})
	// 	}
	// }
}

// StopTask stops existing task in statistics data.
func (analyzer *Analyzer) StopTask(taskID string) error {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()
	analyzer.statistics.setRunning(taskID, false)
	return analyzer.tasksQueue.stop(taskID)
}

func (analyzer *Analyzer) GetTask(taskID string) (*ResultJSON, error) {
	if analyzer.statistics.results[taskID] == nil {
		return nil, errors.New("this task doesn't exist")
	}
	data := analyzer.statistics.results[taskID].JSON()
	return &data, nil
}

// RunTask runs existing task in statistics data.
func (analyzer *Analyzer) RunTask(taskID string) error {
	// analyzer.tasksQueueMu.Lock()
	// defer analyzer.tasksQueueMu.Unlock()
	// data, ok := analyzer.statistics.results[taskID]
	// if !ok {
	// 	return errors.New("there is no such task")
	// }

	// entry := analyzer.target.ParseLog([]byte(data.program))
	// // We should parse only one program
	// if len(entry) != 1 {
	// 	return errors.New("wrong program format")
	// }

	// analyzer.statistics.setRunning(taskID, true)

	// program := entry[0].P
	// task := &Task{
	// 	id:         taskID,
	// 	program:    program,
	// 	isInfinite: true,
	// }

	// analyzer.tasksQueue.pushAll(task)
	return nil
}

// AddProgramResult gets result of program execution by virtual machine.
func (analyzer *Analyzer) AddProgramResult(args *rpctypes.ProgramArgs) {
	if args.TaskID != "" {
		analyzer.statistics.addResult(args)
	}
}

// IsRunning checks whether task is currently runnings.
func (analyzer *Analyzer) IsRunning(taskID string) bool {
	return analyzer.tasksQueue.contains(taskID)
}

// Pools return json file of current manager state.
func (analyzer *Analyzer) Pools() ManagerJSON {
	return analyzer.manager.JSON()
}

// RunPool starts all vms of certain pool.
func (analyzer *Analyzer) RunPool(poolID int) {
	analyzer.manager.runPool(poolID)
}

// StopPool stops all vms of certain pool.
func (analyzer *Analyzer) StopPool(poolID int) {
	analyzer.manager.stopPool(poolID)
}

// CreatePool starts a new pool. It buils a new kernel and runs vms with given config.
func (analyzer *Analyzer) CreatePool(newPoolInfo *AddPoolInfo) error {
	manager := analyzer.manager
	err := manager.createPool(newPoolInfo)
	if err != nil {
		shlogger.Log(fmt.Sprintf("%v", err))
		log.Logf(0, "%v", err)
		return err
	}

	return nil
}

// NextProgram returns next program for execution by virtual machine.
func (analyzer *Analyzer) NextProgram(vmID int) (string, string, []byte, error) {
	analyzer.tasksQueueMu.Lock()

	queue := analyzer.tasksQueue
	if queue.isEmpty(vmID) {
		analyzer.tasksQueueMu.Unlock()
		queue.wait(vmID)
		analyzer.tasksQueueMu.Lock()
	}

	defer analyzer.tasksQueueMu.Unlock()

	task, err := queue.getAndPop(vmID)

	// analyzer.Mutate(task.program)

	if err != nil {
		return "", "", nil, err
	}
	nextProgram := task.program.Serialize()
	return task.id, task.experimentID, nextProgram, err
}

func (analyzer *Analyzer) Mutate(program *prog.Prog) {
	// TODO: rewrite failNth mutation
	for _, call := range program.Calls {
		failNth := call.Props.FailNth
		if failNth > 0 {
			failNth = rand.Intn(20) + 10
		}
		call.Props.FailNth = failNth
	}
}

func (analyzer *Analyzer) findCrashProgram(poolID, vmID int, error string) {
	manager := analyzer.manager
	pool := manager.pools[poolID]
	shlogger.Log(fmt.Sprintf("Start finding crash program in pool %d vm %d", poolID, vmID))
	log.Logf(0, "Start finding crash program in pool %d vm %d", poolID, vmID)

	analyzer.tasksQueueMu.Lock()
	prevTasksQueue := analyzer.tasksQueue.getAllTasks(vmKey(poolID, vmID))
	pool.isWaitingCrashes = true
	analyzer.tasksQueueMu.Unlock()

	isFinished := false
	for index := range prevTasksQueue {
		task := *prevTasksQueue[len(prevTasksQueue)-index-1]
		cnt := 0

		for i := 500; i > 0; i-- {
			task.isInfinite = false
			task.repeat = i
			analyzer.tasksQueueMu.Lock()
			analyzer.tasksQueue.set(vmKey(poolID, vmID), []*Task{&task})
			analyzer.tasksQueueMu.Unlock()
			rep := <-pool.crashChan
			if rep != nil && rep.Title == error {
				log.Logf(0, "Crash %s in pool: %d vm: %d has been found in task %s", error, poolID, vmID, task.id)
				shlogger.Log(fmt.Sprintf("Crash %s in pool: %d vm: %d has been found in task %s", error, poolID, vmID, task.id))
				analyzer.AddProgramResult(&rpctypes.ProgramArgs{
					Pool:   poolID,
					VM:     vmID,
					TaskID: task.id,
					Error:  []byte(rep.Title),
					Report: rep.Report,
				})
				cnt++
				if cnt >= 20 {
					prevTasksQueue = analyzer.tasksQueue.removeIndex(prevTasksQueue, len(prevTasksQueue)-index-1)
					task.isInfinite = true
					task.repeat = -1
					prevTasksQueue = append(prevTasksQueue, &task)
					isFinished = true
					break
				}
			}
		}
		if isFinished {
			break
		}
	}

	analyzer.tasksQueueMu.Lock()
	analyzer.tasksQueue.set(vmKey(poolID, vmID), prevTasksQueue)
	analyzer.tasksQueueMu.Unlock()
	pool.isWaitingCrashes = false

	shlogger.Log(fmt.Sprintf("Finish finding crash program in pool %d vm %d", poolID, vmID))
	log.Logf(0, "Finish finding crash program in pool %d vm %d", poolID, vmID)
}

// Experiments implementation functions

func (analyzer *Analyzer) GetPrograms() map[string]ProgramJSON {
	programs := analyzer.programs
	answer := make(map[string]ProgramJSON, 0)

	for hash, program := range programs {
		answer[hash] = ProgramJSON{
			Name: program.name,
			Prog: string(program.prog.Serialize()),
		}
	}

	return answer
}

func (analyzer *Analyzer) AddPrograms(programs []*prog.Prog, name string) {
	for _, program := range programs {
		programID := ProgramHash(program)
		analyzer.programs[programID] = &Program{
			prog: program,
			name: name,
		}
	}
}

func (analyzer *Analyzer) DeleteProgram(id string) error {
	if _, ok := analyzer.programs[id]; ok {
		delete(analyzer.programs, id)
		return nil
	} else {
		return errors.New("program " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) CreateExperiment(name string, programs []string, repeats []int, pools []int, repeat int, algorithmFlag int) {
	progs := make([]*ProgramRepeat, 0)
	for i, programID := range programs {
		progs = append(progs, &ProgramRepeat{
			program: &Program{
				prog: analyzer.programs[programID].prog,
				name: analyzer.programs[programID].name,
			},
			repeat: repeats[i],
		})
	}
	experiment := NewExperiment(analyzer, name, progs, pools, repeat, algorithmFlag)
	analyzer.experiments[name] = experiment
	analyzer.statistics.results[name] = NewResult(name, &ExperimentInfo{
		programs:      progs,
		pools:         pools,
		repeat:        repeat,
		algorithmFlag: algorithmFlag,
	})
}

func (analyzer *Analyzer) RunExperiment(id string) error {
	if experiment, ok := analyzer.experiments[id]; ok {
		experiment.Run()
		analyzer.statistics.setRunning(experiment.name, true)
		return nil
	} else {
		return errors.New("this experiment doesn't exist")
	}
}

func (analyzer *Analyzer) StopExperiment(id string) error {
	if experiment, ok := analyzer.experiments[id]; ok {
		experiment.Stop()
		analyzer.statistics.setRunning(experiment.name, true)
		return nil
	} else {
		return errors.New("this experiment doesn't exist")
	}
}

func (analyzer *Analyzer) DeleteExperiment(id string) error {
	err := analyzer.StopExperiment(id)
	if err != nil {
		return err
	}
	return analyzer.statistics.deleteExperiment(id)
}
