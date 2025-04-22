package main

import (
	"crypto/sha256"
	"encoding/base64"
	"flag"
	_ "net/http/pprof"
	"os"
	"path/filepath"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/tool"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	"github.com/google/syzkaller/vm"
)

const InfinityFlag = -1

// @title Syz-analyzer API
// @version 1.0
// @description This is a sample server for a syz-analyzer API.
// @BasePath /

func main() {
	var configs tool.CfgsFlag
	flag.Var(&configs, "configs", "list of configuration files for kernels divided by comma")
	flagDebug := flag.Bool("debug", false, "Print debug info from virtual machines")
	flagRepeats := flag.Int("repeat", InfinityFlag, "how many times reproducers will be run on each virtual machine (infinite if empty)")
	flagAddress := flag.String("address", "127.0.0.1:8080", "address for the http server.")
	flagData := flag.String("data", "", "path current data in json file, if exists")
	flagUpdateData := flag.Int("update", 0, "automatic data saving each x seconds (never if 0)")
	flagClearPoolsFolder := flag.Bool("clear-pools", false, "clear folder with previously added pools")
	flag.Parse()

	if len(configs) == 0 {
		log.Errorf("There are no configs for virtual machines")
		flag.Usage()
		os.Exit(-1)
	}

	pools := make(map[int]*PoolInfo)
	for idx, config := range configs {
		var err error
		pool := NewPoolInfo()
		pool.config, err = mgrconfig.LoadFile(config)
		if err != nil {
			log.Fatalf("%v", err)
		}
		pool.pool, err = vm.Create(pool.config, *flagDebug)
		if err != nil {
			log.Fatalf("%v", err)
		}
		pool.reporter, err = report.NewReporter(pool.config)
		if err != nil {
			log.Fatalf("failed to create reporter for pool %d: %v", idx, err)
		}
		pools[idx] = pool
	}

	config := pools[0].config

	addr := config.RPC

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
		target:      config.Target,
		addr:        addr,
		runnerBin:   runnerBin,
		executorBin: executorBin,
		tasksQueue:  &TasksQueue{queue: make(map[int]*VMInfo)},
		programs:    make(map[string]*Program),
		experiments: make(map[string]Experiment),
	}

	server, err := createRPCServer(analyzer)
	if err != nil {
		log.Fatalf("%v", err)
	}
	analyzer.server = server

	// Delete directory for custom kernels and create a new one
	if *flagClearPoolsFolder {
		os.RemoveAll("./kernels/")
	}
	os.MkdirAll("./kernels/", 0777)

	analyzer.manager = NewManager(analyzer, config.Target, "", analyzer.server.port, executorBin, runnerBin, *flagDebug)

	analyzer.initialiseStatistics(*flagData, *flagUpdateData)

	analyzer.initialiseInstances(pools)

	monitor := NewMonitor(analyzer)

	if len(flag.Args()) > 0 && analyzer.experiments["initial"] == nil {
		programs := loadPrograms(config.Target, flag.Args())
		progs := make([]string, 0)
		repeats := make([]int, 0)
		for _, prog := range programs {
			progs = append(progs, ProgramHash(prog))
			repeats = append(repeats, 1)
		}
		poolIDs := make([]int, 0, len(pools))
		for id := range pools {
			poolIDs = append(poolIDs, id)
		}
		analyzer.AddPrograms(programs, "initial")
		analyzer.CreateExperiment(
			"initial",
			progs,
			repeats,
			poolIDs,
			[]string{},
			*flagRepeats,
			AlgoBasic,
		)
		analyzer.RunExperiment("initial")
	}

	monitor.listenAndServe(*flagAddress)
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

func loadProgramFromString(target *prog.Target, program string) []*prog.Prog {
	var progs []*prog.Prog
	for _, entry := range target.ParseLog([]byte(program)) {
		progs = append(progs, entry.P)
	}
	log.Logf(0, "number of loaded programs: %d", len(progs))
	return progs
}

// Hash returns a sha256 hash of the string.
func Hash(key string) string {
	hasher := sha256.New()
	hasher.Write([]byte(key))
	hash := base64.URLEncoding.EncodeToString(hasher.Sum(nil))
	return hash
}

// ProgramHash returns a sha256 hash of the program.
func ProgramHash(program *prog.Prog) string {
	hasher := sha256.New()
	hasher.Write(program.Serialize())
	hash := base64.URLEncoding.EncodeToString(hasher.Sum(nil))
	return hash
}

// vmKey converts poolId and vmId to virtual machine key.
func vmKey(poolId, vmId int) int {
	return poolId*1000 + vmId
}

// currentTime returns formated current date & time
func currentTime() string {
	return time.Now().Format("15:04:05 02-01-2006")
}
