package main

import (
	"testing"

	"github.com/google/syzkaller/prog"
)

func createTestAnalyzer(t *testing.T) *Analyzer {
	target, err := prog.GetTarget("test", "64")
	if err != nil {
		t.Fatalf("failed to initialise test target: %v", err)
	}

	analyzer := &Analyzer{
		target:      target,
		tasksQueue:  &TasksQueue{queue: make(map[int]*VMInfo)},
		programs:    make(map[string]*Program),
		experiments: make(map[string]*Experiment),
	}
	analyzer.manager = NewManager(analyzer, target, "", 8080, "", "", false)

	analyzer.server, err = createRPCServer(analyzer)
	if err != nil {
		t.Fatalf("failed to initialise RPC server: %v", err)
	}

	return analyzer
}

func getTestProgram(t *testing.T) *prog.Prog {
	p := "breaks_returns()\n" +
		"minimize$0(0x1, 0x1)\n" +
		"test$res0()\n"
	target := prog.InitTargetTest(t, "test", "64")
	prog, err := target.Deserialize([]byte(p), prog.Strict)
	if err != nil {
		t.Fatalf("failed to deserialise test program: %v", err)
	}
	return prog
}

func getTestTask(t *testing.T) *Task {
	p := getTestProgram(t)
	task := &Task{
		program:         p,
		id:              ProgramHash(p),
		experimentID:    "test",
		isInfinite:      false,
		repeat:          10,
		localRepeat:     1,
		localRepeatBase: 1,
	}

	return task
}
