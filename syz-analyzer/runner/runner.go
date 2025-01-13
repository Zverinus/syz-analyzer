package main

import (
	"flag"
	"runtime"

	"github.com/google/syzkaller/pkg/ipc"
	"github.com/google/syzkaller/pkg/ipc/ipcconfig"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/rpctype"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
)

// Runner realises logic of program execution on a virtual machine.
type Runner struct {
	client *rpctype.RPCClient
	target *prog.Target
	opts   *ipc.ExecOpts
	config *ipc.Config
	pool   int
	vm     int
}

func main() {
	flagVM := flag.Int("vm", 0, "vm id")
	flagPool := flag.Int("pool", 0, "pool id")
	flagAddr := flag.String("addr", "", "address for rpc")
	flagOS := flag.String("os", runtime.GOOS, "target os")
	flagArch := flag.String("arch", runtime.GOARCH, "target architecture")
	flag.Parse()

	target, err := prog.GetTarget(*flagOS, *flagArch)
	if err != nil {
		log.Fatal(err)
	}

	config, opts, err := ipcconfig.Default(target)
	if err != nil {
		log.Fatal(err)
	}

	timeouts := config.Timeouts
	client, err := rpctype.NewRPCClient(*flagAddr, timeouts.Scale)

	runner := &Runner{
		client: client,
		target: target,
		opts:   opts,
		config: config,
		pool:   *flagPool,
		vm:     *flagVM,
	}

	res := &syz_analyzer.ProgramResults{}
	if err := runner.client.Call("Analyzer.NextProgram", &syz_analyzer.ProgramArgs{Pool: runner.pool, VM: runner.vm, TaskID: ""}, res); err != nil {
		log.Fatalf("Can't get initial programm: %v", err)
	}

	runner.Run(res.Prog, res.TaskID, res.ExperimentID)
}

// Run returns results of task execution and gets next program.
func (runner *Runner) Run(firstProgram []byte, taskID string, experimentID string) {
	rawProgram, taskID, experimentID := firstProgram, taskID, experimentID

	env, err := ipc.MakeEnv(runner.config, 0)
	if err != nil {
		log.Fatalf("%v", err)
	}

	for {
		program, err := runner.target.Deserialize(rawProgram, prog.NonStrict)
		if err != nil {
			log.Fatalf("Task %s of experiment %s: %v", taskID, experimentID, err)
		}

		output, info, hanged, err := env.Exec(runner.opts, program)
		if err != nil {
			log.Logf(0, "Task %s of experiment %s: %v\n", taskID, experimentID, err)
		}
		log.Logf(0, "Results task %s of experiment %s: %s", taskID, experimentID, output)

		args := &syz_analyzer.ProgramArgs{
			Pool:         runner.pool,
			VM:           runner.vm,
			TaskID:       taskID,
			ExperimentID: experimentID,
			Info:         info,
			Hanged:       hanged,
			Error:        output,
		}

		res := &syz_analyzer.ProgramResults{}

		if err := runner.client.Call("Analyzer.NextProgram", args, res); err != nil {
			log.Fatalf("Can't get next programm: %v", err)
		}

		rawProgram, taskID, experimentID = res.Prog, res.TaskID, res.ExperimentID
		if rawProgram == nil {
			return
		}
	}
}
