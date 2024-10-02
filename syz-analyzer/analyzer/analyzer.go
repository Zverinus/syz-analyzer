package main

import (
	"errors"
	"math/rand"
	"os"
	"os/signal"
	"sync"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
)

type Analyzer struct {
	server       *RPCServer
	manager      *Manager
	programs     map[string]*prog.Prog
	target       *prog.Target
	addr         string
	runnerBin    string
	executorBin  string
	statistics   *Statistics
	tasksQueue   *TasksQueue
	tasksQueueMu sync.Mutex
}

// onInterruptListener asks Statistics object to report
// execution statistics when an os.Interrupt occurs and Exit().
func (analyzer *Analyzer) onInterruptListener() {
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt)

	go func() {
		<-signalChan
		defer os.Exit(0)

		//analyzer.statistics.Print()
	}()
}

// initialiseStatistics creates Statistics object.
func (analyzer *Analyzer) initialiseStatistics(flagData string) {
	// TODO: Rewrite pools info in statistics
	analyzer.statistics = MakeStatistics(100, flagData, &analyzer.programs)

	analyzer.onInterruptListener()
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
		analyzer.programs[programID] = program
	}

	for poolID, pool := range analyzer.manager.pools {
		count := pool.pool.Count()
		for vmID := 0; vmID < count; vmID++ {
			analyzer.AddTasksByID(vmKey(poolID, vmID), programs, name, repeat)
		}
	}
}

// AddTasksByID adds list of programs to the certain virtual machine.
func (analyzer *Analyzer) AddTasksByID(vmID int, programs []*prog.Prog, name string, repeat int) {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, program := range programs {
		hash := ProgramHash(program)
		analyzer.statistics.createTask(hash, program, name)
		if !analyzer.tasksQueue.contains(hash) {
			analyzer.tasksQueue.push(vmID, &Task{
				program:    program,
				id:         hash,
				isInfinite: repeat == InfinityFlag,
				repeat:     repeat,
			})
		}
	}
}

func (analyzer *Analyzer) StopTask(taskID string) error {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()
	analyzer.statistics.setRunning(taskID, false)
	return analyzer.tasksQueue.stop(taskID)
}

// RunTask runs existing task in statistics data.
func (analyzer *Analyzer) RunTask(taskID string) error {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()
	data, ok := analyzer.statistics.results[taskID]
	if !ok {
		return errors.New("there is no such task")
	}

	entry := analyzer.target.ParseLog([]byte(data.program))
	// We should parse only one program
	if len(entry) != 1 {
		return errors.New("wrong program format")
	}

	analyzer.statistics.setRunning(taskID, true)

	program := entry[0].P
	task := &Task{
		id:         taskID,
		program:    program,
		isInfinite: true,
	}

	analyzer.tasksQueue.pushAll(task)
	return nil
}

// AddProgramResult gets result of program execution by virtual machine.
func (analyzer *Analyzer) AddProgramResult(args *syz_analyzer.ProgramArgs) {
	if args.TaskID != "" {
		analyzer.statistics.addResult(args)
	}
}

func (analyzer *Analyzer) IsRunning(taskID string) bool {
	return analyzer.tasksQueue.contains(taskID)
}

func (analyzer *Analyzer) DeleteTask(taskID string) {
	if analyzer.tasksQueue.contains(taskID) {
		analyzer.tasksQueue.stop(taskID)
	}
	analyzer.statistics.deleteTask(taskID)
}

func (analyzer *Analyzer) GetPools() ManagerJSON {
	return analyzer.manager.JSON()
}

func (analyzer *Analyzer) RunPool(poolID int) {
	analyzer.manager.runPool(poolID)
}

func (analyzer *Analyzer) StopPool(poolID int) {
	analyzer.manager.stopPool(poolID)
}

func (analyzer *Analyzer) CreatePool(newPoolInfo *NewPoolInfo) {
	manager := analyzer.manager
	manager.createPool(newPoolInfo)

	poolID := manager.poolsCounter - 1
	pool := manager.pools[poolID]
	vmsCount := pool.pool.Count()

	analyzer.tasksQueueMu.Lock()
	tasks := analyzer.tasksQueue.getAnyTasksList()

	for vmID := 0; vmID < vmsCount; vmID++ {
		for _, task := range tasks {
			analyzer.tasksQueue.push(vmKey(poolID, vmID), task)
		}
	}
	analyzer.tasksQueueMu.Unlock()
}

// NextProgram returns next program for execution by virtual machine.
func (analyzer *Analyzer) NextProgram(vmID int) (string, []byte, error) {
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
		return "", nil, err
	}
	nextProgram := task.program.Serialize()
	return task.id, nextProgram, err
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
