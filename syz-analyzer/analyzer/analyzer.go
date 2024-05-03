package main

import (
	"errors"
	"fmt"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
	"github.com/google/syzkaller/vm"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
)

type PoolInfo struct {
	config *mgrconfig.Config
	pool   *vm.Pool
}

type Analyzer struct {
	pools        map[int]*PoolInfo
	server       *RPCServer
	programs     map[string]*prog.Prog
	target       *prog.Target
	addr         string
	runnerBin    string
	executorBin  string
	vmStopChan   chan bool
	statistics   *Statistics
	wgFinish     sync.WaitGroup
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

		analyzer.statistics.printStatistics()
	}()
}

// initialiseStatistics creates Statistics object.
func (analyzer *Analyzer) initialiseStatistics(flagStats *string) {
	var sw io.Writer
	if *flagStats == "" {
		sw = os.Stdout
	} else {
		currentDir, err := filepath.Abs(filepath.Dir(os.Args[0]))
		if err != nil {
			log.Fatalf("failed to create stats file: %v", err)
		}
		file := filepath.Join(currentDir, *flagStats)
		sw, err = os.Create(file)
		if err != nil {
			log.Fatalf("failed to create stats file: %v", err)
		}
	}
	rawPrograms := make([]string, 0)
	for _, program := range analyzer.programs {
		rawPrograms = append(rawPrograms, string(program.Serialize()))
	}
	analyzer.statistics = initStatistics(len(analyzer.pools), sw, &analyzer.programs)

	analyzer.onInterruptListener()
}

// initialiseInstances initialises all virtual machines.
func (analyzer *Analyzer) initialiseInstances() {
	for poolID, pool := range analyzer.pools {
		count := pool.pool.Count()
		for vmID := 0; vmID < count; vmID++ {
			go func(pool *PoolInfo, poolID, vmID int) {
				analyzer.createInstance(pool, poolID, vmID)
			}(pool, poolID, vmID)
		}
	}
}

// createInstance creates instances of each virtual machine.
func (analyzer *Analyzer) createInstance(pool *PoolInfo, poolID, vmID int) {
	instance, err := pool.pool.Create(vmID)
	if err != nil {
		log.Fatalf("%v", err)
	}

	port, err := instance.Forward(analyzer.server.port)
	if err != nil {
		log.Fatalf("%v with port %s\n", err, port)
	}

	runnerBin, err := instance.Copy(analyzer.runnerBin)
	if err != nil {
		log.Fatalf("%v", err)
	}
	_, err = instance.Copy(analyzer.executorBin)
	if err != nil {
		log.Fatalf("%v", err)
	}

	// TODO: add new-env variable
	command := fmt.Sprintf("%s -os=%s -arch=%s -addr=%s -pool=%d -vm=%d", runnerBin, pool.config.TargetOS, pool.config.TargetArch, port, poolID, vmID)
	_, _, err = instance.Run(pool.config.Timeouts.VMRunningTime, analyzer.vmStopChan, command)
	if err != nil {
		log.Fatalf("%v", err)
	}
}

// addTasks adds list of programs to every virtual machine.
func (analyzer *Analyzer) addTasks(programs []*prog.Prog, repeat int) {
	for _, program := range programs {
		programID := getProgramHash(program)
		analyzer.programs[programID] = program
	}

	for poolID, pool := range analyzer.pools {
		count := pool.pool.Count()
		for vmID := 0; vmID < count; vmID++ {
			analyzer.addTasksToVM(vmKey(poolID, vmID), programs, repeat)
		}
	}
}

// addTasks adds list of programs to the certain virtual machine.
func (analyzer *Analyzer) addTasksToVM(vmID int, programs []*prog.Prog, repeat int) {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, program := range programs {
		analyzer.tasksQueue.push(vmID, &Task{
			program:    program,
			id:         getProgramHash(program),
			isInfinite: repeat == InfinityFlag,
			repeat:     repeat,
		})
	}
}

func (analyzer *Analyzer) stopTask(taskID string) error {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()
	return analyzer.tasksQueue.stop(taskID)
}

// addProgramResult gets result of program execution by virtual machine.
func (analyzer *Analyzer) addProgramResult(args *syz_analyzer.ProgramArgs) {
	if args.TaskID != "" {
		analyzer.statistics.addResult(args)
	}
}

// getNextProgram returns next program for execution by virtual machine.
func (analyzer *Analyzer) getNextProgram(vmID int) (string, []byte, error) {
	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	if analyzer.tasksQueue.isEmpty(vmID) {
		err := errors.New("there are no more tasks for this vm")
		return "", nil, err
	}
	task, err := analyzer.tasksQueue.getAndPop(vmID)
	if err != nil {
		return "", nil, err
	}
	nextProgram := task.program.Serialize()
	return task.id, nextProgram, err
}
