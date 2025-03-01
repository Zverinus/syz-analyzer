package main

import (
	"os/exec"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/syz-analyzer/cmdrunner"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

type BisectExperiment struct {
	analyzer     *Analyzer
	name         string
	tasks        []Task
	repeat       int
	errMessage   string
	link         string
	goodCommit   string
	badCommit    string
	kernelConfig string
	isRunning    bool
}

func NewBisectExperiment(
	analyzer *Analyzer,
	name string,
	programs []*ProgramRepeat,
	repeat int,
	errMessage string,
	link string,
	goodCommit string,
	badCommit string,
	kernelConfig string,
) *BisectExperiment {
	tasks := make([]Task, 0)

	for _, data := range programs {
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

	return &BisectExperiment{
		analyzer:   analyzer,
		name:       name,
		tasks:      tasks,
		repeat:     repeat,
		errMessage: errMessage,
		link:       link,
		goodCommit: goodCommit,
		badCommit:  badCommit,
		isRunning:  false,
	}
}

func (experiment *BisectExperiment) Name() string {
	return experiment.name
}

func (*BisectExperiment) Type() string {
	return "bisect"
}

func (experiment *BisectExperiment) Run() {
	manager := experiment.analyzer.manager

	folder, err := manager.cloneKernel(experiment.link)
	if err != nil {
		log.Logf(0, "%v", err)
		shlogger.Logf("%v", err)
		return
	}

	cmd := exec.Command("git", "bisect", "start")
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		log.Logf(0, "%v", err)
		shlogger.Logf("%v", err)
		return
	}

	cmd = exec.Command("git", "bisect", "bad", experiment.badCommit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		log.Logf(0, "%v", err)
		shlogger.Logf("%v", err)
		return
	}

	cmd = exec.Command("git", "bisect", "good", experiment.goodCommit)
	cmd.Dir = folder
	err = cmdrunner.RunAndMonitor(cmd)
	if err != nil {
		log.Logf(0, "%v", err)
		shlogger.Logf("%v", err)
		return
	}

	// loop
	// wait
	// rebuild kernel
	// git bisect good/bad
	// loop
	// get final commit

	// cmd := exec.Command("git", "clone", link, folder)
	// cmd.Dir = experiment.analyzer.manager.workingDir
	// err := cmdrunner.RunAndMonitor(cmd)
}

func (experiment *BisectExperiment) Stop() {
	experiment.isRunning = false
}
