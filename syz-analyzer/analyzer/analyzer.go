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
	pools       map[int]*PoolInfo
	server      *RPCServer
	programs    []*prog.Prog
	target      *prog.Target
	addr        string
	runnerBin   string
	executorBin string
	vmStopChan  chan bool
	statistics  *Statistics
	wgFinish    sync.WaitGroup
	tasksQueue  *TasksQueue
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
	analyzer.statistics = initStatistics(len(analyzer.pools), sw, &rawPrograms)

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

	command := fmt.Sprintf("%s -os=%s -arch=%s -addr=%s -pool=%d -vm=%d", runnerBin, pool.config.TargetOS, pool.config.TargetArch, port, poolID, vmID)
	_, _, err = instance.Run(pool.config.Timeouts.VMRunningTime, analyzer.vmStopChan, command)
	if err != nil {
		log.Fatalf("%v", err)
	}
}

// initialiseTasks adds tasks for all virtual machines.
func (analyzer *Analyzer) initialiseTasks(repeat int) {
	for poolID, pool := range analyzer.pools {
		count := pool.pool.Count()
		for vmID := 0; vmID < count; vmID++ {
			analyzer.addTasksToVM(vmKey(poolID, vmID), analyzer.programs, repeat, 0)
		}
	}
}

func (analyzer *Analyzer) addTasks(programs []*prog.Prog, repeat int) {
	offset := len(analyzer.programs)
	for _, program := range programs {
		analyzer.programs = append(analyzer.programs, program)
		analyzer.statistics.programs = append(analyzer.statistics.programs, string(program.Serialize()))
	}

	for poolID, pool := range analyzer.pools {
		count := pool.pool.Count()
		for vmID := 0; vmID < count; vmID++ {
			analyzer.addTasksToVM(vmKey(poolID, vmID), programs, repeat, offset)
		}
	}
}

// addTasks adds list of programs to the certain virtual machine.
func (analyzer *Analyzer) addTasksToVM(vmID int, programs []*prog.Prog, repeat int, offset int) {
	for id, program := range programs {
		analyzer.tasksQueue.push(vmID, &Task{
			program:    program,
			id:         int64(id + offset),
			isInfinite: repeat == INFINITY_FLAG,
			repeat:     repeat,
		})
	}
}

// addProgramResult gets result of program execution by virtual machine.
func (analyzer *Analyzer) addProgramResult(args *syz_analyzer.ProgramArgs) {
	if args.TaskID != -1 {
		analyzer.statistics.addResult(args)
	}
}

// getNextProgram returns next program for execution by virtual machine.
func (analyzer *Analyzer) getNextProgram(vmID int) (int64, []byte, error) {
	if analyzer.tasksQueue.isEmpty(vmID) {
		err := errors.New("there are no more tasks for this vm")
		return -1, nil, err
	}
	task, err := analyzer.tasksQueue.getAndPop(vmID)
	if err != nil {
		return -1, nil, err
	}
	nextProgram := task.program.Serialize()
	return task.id, nextProgram, err
}
