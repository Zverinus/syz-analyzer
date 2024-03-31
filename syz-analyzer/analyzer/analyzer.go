package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/tool"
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
	addr        string
	runnerBin   string
	executorBin string
	vmStopChan  chan bool
	statistics  *Statistics
	wgFinish    sync.WaitGroup
	tasksQueue  *TasksQueue
}

func main() {
	var configs tool.CfgsFlag
	flag.Var(&configs, "configs", "list of configuration files for kernels divided by comma")
	flagDebug := flag.Bool("debug", false, "print debug info from virtual machines")
	flagStats := flag.String("stats", "", "where stats will be written after execution, default: stdout")
	flagRepeats := flag.Int("repeat", 1000, "how many times reproducers will be run on each virtual machine")
	flagData := flag.String("data", "", "path current data in json file, if exists")
	flag.Parse()

	if len(configs) == 0 {
		log.Errorf("There are no configs for virtual machines")
		flag.Usage()
		os.Exit(-1)
	}

	if len(flag.Args()) == 0 {
		log.Errorf("There are no reproducers for testing")
		os.Exit(-1)
	}

	pools := make(map[int]*PoolInfo)
	for idx, config := range configs {
		var err error
		pool := &PoolInfo{}
		pool.config, err = mgrconfig.LoadFile(config)
		if err != nil {
			log.Fatalf("%v", err)
		}
		pool.pool, err = vm.Create(pool.config, *flagDebug)
		if err != nil {
			log.Fatalf("%v", err)
		}
		pools[idx] = pool
	}

	config := pools[0].config

	addr := config.RPC

	programs := loadPrograms(config.Target, flag.Args())

	exe := config.SysTarget.ExeExtension
	runnerBin := filepath.Join(config.Syzkaller, "bin", config.Target.OS+"_"+config.Target.Arch, "syz-runner"+exe)
	if !osutil.IsExist(runnerBin) {
		log.Fatalf("bad syzkaller config: can't find %v", runnerBin)
	}

	executorBin := config.ExecutorBin
	if !osutil.IsExist(runnerBin) {
		log.Fatalf("bad syzkaller config: can't find %v", executorBin)
	}

	analyzer := &Analyzer{
		pools:       pools,
		programs:    programs,
		addr:        addr,
		runnerBin:   runnerBin,
		executorBin: executorBin,
		tasksQueue:  &TasksQueue{queue: make(map[int][]int)},
	}

	analyzer.initialiseTasks(*flagRepeats)

	server, err := createRPCServer(analyzer)
	if err != nil {
		log.Fatalf("%v", err)
	}
	analyzer.server = server

	analyzer.initialiseStatistics(flagStats)

	if len(*flagData) != 0 {
		go analyzer.statistics.loadDataFromJSON(*flagData)
	}

	analyzer.initialiseInstances()

	monitor := initMonitor(analyzer.statistics)

	go monitor.listenAndServe("127.0.0.1:8080")

	analyzer.wgFinish.Add(1)
	analyzer.wgFinish.Wait()

	analyzer.statistics.printStatistics()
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
			analyzer.addTasks(vmKey(poolID, vmID), analyzer.programs, repeat)
		}
	}
}

// addTasks adds list of programs to the certain virtual machine.
func (analyzer *Analyzer) addTasks(vmID int, programs []*prog.Prog, repeat int) {
	for i := 0; i < repeat; i++ {
		for programID := range programs {
			analyzer.tasksQueue.push(vmID, programID)
		}
	}
}

// loadPrograms loads syz-lang programs from list of files.
func loadPrograms(target *prog.Target, files []string) []*prog.Prog {
	var progs []*prog.Prog
	for _, filePath := range files {
		data, err := os.ReadFile(filePath)
		if err != nil {
			log.Fatalf("can't read repro file: %v", err)
		}
		for _, entry := range target.ParseLog(data) {
			progs = append(progs, entry.P)
		}
	}
	log.Logf(0, "number of loaded programs: %d", len(progs))
	return progs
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
		if analyzer.tasksQueue.isFinished() {
			defer analyzer.wgFinish.Done()
		}
		err := errors.New("there are no more tasks for this vm")
		return -1, nil, err
	}
	nextProgramID, err := analyzer.tasksQueue.getAndPop(vmID)
	if err != nil {
		return -1, nil, err
	}
	nextProgram := analyzer.programs[nextProgramID].Serialize()
	return int64(nextProgramID), nextProgram, err
}
