package main

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
)

func TestNextProgram(t *testing.T) {
	analyzer := createTestAnalyzer(t)
	task := getTestTask(t)
	analyzer.tasksQueue.push(0, task)
	want := &rpctypes.ProgramResults{
		ExperimentID: "test",
		Prog:         task.program.Serialize(),
		TaskID:       task.id,
	}

	args := &rpctypes.ProgramArgs{
		Pool: 0,
		VM:   0,
	}
	results := &rpctypes.ProgramResults{}
	if err := analyzer.server.NextProgram(args, results); err != nil {
		t.Fatalf("failed to get NextProgram: %v", err)
	}

	if dif := cmp.Diff(want, results); dif != "" {
		t.Fatalf("NextProgram result mismatch (-want +got): \n%v", dif)
	}
}

func TestWaitNextProgram(t *testing.T) {
	analyzer := createTestAnalyzer(t)
	task := getTestTask(t)
	want := &rpctypes.ProgramResults{
		ExperimentID: "test",
		Prog:         task.program.Serialize(),
		TaskID:       task.id,
	}

	args := &rpctypes.ProgramArgs{
		Pool: 0,
		VM:   0,
	}
	results := &rpctypes.ProgramResults{}

	go func() {
		time.Sleep(2 * time.Second)
		analyzer.tasksQueue.push(0, task)
	}()

	if err := analyzer.server.NextProgram(args, results); err != nil {
		t.Fatalf("failed to get NextProgram: %v", err)
	}

	if dif := cmp.Diff(want, results); dif != "" {
		t.Fatalf("NextProgram result mismatch (-want +got): \n%v", dif)
	}
}
