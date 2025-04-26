package main

import (
	"fmt"
	"sync"

	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

type Experiment interface {
	// Return experiment's type (e.g. basic or bisect).
	Type() string
	// Starts experiment execution.
	Run()
	// Interrupts experiment execution.
	// After Stop() experiment should be started from the very beginning.
	Stop()
	// Catches vm's execution result and proccess it (e.g. target error was found).
	ProcessResult(*rpctypes.ProgramArgs)
	// Cast experimen't data to json format.
	JSON() any
}

// Constants for experiment types
const (
	ExpBasic  string = "basic"
	ExpBisect string = "bisect"
)

const (
	AlgoBasic  int = 0x1
	AlgoMutate int = 0x2
	AlgoAll    int = 0x3
)

type BasicExperiment struct {
	analyzer            *Analyzer
	name                string
	category            string
	tasks               []Task
	programs            []*ProgramRepeat
	pools               []int
	targetErrorsMessage []string
	repeat              int
	algorithmFlag       int
	isRunning           bool
	totalRuns           int
	successfulRuns      int
	targetRuns          int
	targetErrors        map[string]*ErrorInfo
	extraneousRuns      int
	extraneousErrors    map[string]*ErrorInfo
	trashRuns           int
	trashErrors         map[string]*ErrorInfo
	dateAdded           string
	statsMu             sync.Mutex
}

type ProgramRepeat struct {
	program *Program
	repeat  int
}

type ErrorInfo struct {
	error   string
	reports map[int][]string
	pools   map[int]int
	count   int
}

func NewErrorInfo(error string) *ErrorInfo {
	return &ErrorInfo{
		count:   0,
		error:   error,
		pools:   make(map[int]int),
		reports: make(map[int][]string),
	}
}

func NewExperiment(analyzer *Analyzer, name string, programs []*ProgramRepeat, pools []int, targetErrors []string, repeat int, algorithmFlag int) *BasicExperiment {
	tasks := make([]Task, 0)

	for _, data := range programs {
		if algorithmFlag&AlgoBasic != 0 {
			task := Task{
				program:         data.program.prog,
				id:              name + ":" + ProgramHash(data.program.prog),
				experimentID:    name,
				localRepeat:     data.repeat,
				localRepeatBase: data.repeat,
				isInfinite:      repeat == -1,
				repeat:          repeat,
			}
			tasks = append(tasks, task)
		}
		if algorithmFlag&AlgoMutate != 0 {
			for i := range 10 {
				task := Task{
					program:         analyzer.Mutate(data.program).prog,
					id:              name + ":" + ProgramHash(data.program.prog) + "-mutated-" + fmt.Sprint(i),
					experimentID:    name,
					localRepeat:     data.repeat,
					localRepeatBase: data.repeat,
					isInfinite:      repeat == -1,
					repeat:          repeat,
				}
				tasks = append(tasks, task)
			}
		}
	}

	return &BasicExperiment{
		analyzer:            analyzer,
		name:                name,
		category:            ExpBasic,
		tasks:               tasks,
		pools:               pools,
		targetErrorsMessage: targetErrors,
		repeat:              repeat,
		algorithmFlag:       algorithmFlag,
		isRunning:           false,
		programs:            programs,
		targetErrors:        map[string]*ErrorInfo{},
		extraneousErrors:    map[string]*ErrorInfo{},
		trashErrors:         map[string]*ErrorInfo{},
		dateAdded:           currentTime(),
	}
}

func (experiment *BasicExperiment) Type() string {
	return experiment.category
}

func (experiment *BasicExperiment) Run() {
	shlogger.Logf("Experiment <%s> has been started", experiment.name)

	experiment.isRunning = true

	analyzer := experiment.analyzer
	pools := analyzer.manager.pools

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, poolID := range experiment.pools {
		pool := pools[poolID]
		if pool.status == MStatusStopped {
			analyzer.manager.runPool(poolID)
		}

		vmCount := pool.pool.Count()
		for vmID := range vmCount {
			tasks := make([]Task, len(experiment.tasks))
			copy(tasks, experiment.tasks)
			for _, task := range tasks {
				analyzer.tasksQueue.push(vmKey(poolID, vmID), &task)
			}
		}
	}
}

func (experiment *BasicExperiment) Stop() {
	analyzer := experiment.analyzer

	analyzer.tasksQueueMu.Lock()
	defer analyzer.tasksQueueMu.Unlock()

	for _, task := range experiment.tasks {
		if analyzer.tasksQueue.contains(task.id) {
			analyzer.tasksQueue.stop(task.id)
		}
	}

	shlogger.Logf("Experiment <%s> has been stopped", experiment.name)
	experiment.isRunning = false
}

func (experiment *BasicExperiment) ProcessResult(result *rpctypes.ProgramArgs) {
	experiment.statsMu.Lock()
	defer experiment.statsMu.Unlock()

	experiment.totalRuns++

	targetErrors := &experiment.targetErrorsMessage

	if result.Error == nil {
		experiment.successfulRuns++
		return
	}

	output := string(result.Error[:])
	errorID := Hash(output)
	isTrash := classfier.IsTrashError(output)

	if isTrash {
		if experiment.trashErrors == nil {
			experiment.trashErrors = make(map[string]*ErrorInfo)
		}

		if experiment.trashErrors[errorID] == nil {
			experiment.trashErrors[errorID] = NewErrorInfo(output)
		}

		experiment.trashRuns++

		if experiment.trashErrors[errorID].reports[result.Pool] == nil {
			experiment.trashErrors[errorID].reports[result.Pool] = make([]string, 0)
		}

		if result.Report != nil {
			experiment.trashErrors[errorID].reports[result.Pool] = append(experiment.trashErrors[errorID].reports[result.Pool], string(result.Report))
		}
		experiment.trashErrors[errorID].pools[result.Pool]++
		experiment.trashErrors[errorID].count++
		return
	}
	reporter := experiment.analyzer.manager.pools[result.Pool].reporter
	parsedReport := reporter.Parse([]byte(output))

	isTarget := classfier.IsTargetError(targetErrors, output, parsedReport.Title)
	if isTarget {
		if experiment.targetErrors == nil {
			experiment.targetErrors = make(map[string]*ErrorInfo)
		}

		if experiment.targetErrors[errorID] == nil {
			experiment.targetErrors[errorID] = NewErrorInfo(output)
		}

		if experiment.targetErrors[errorID].reports[result.Pool] == nil {
			experiment.targetErrors[errorID].reports[result.Pool] = make([]string, 0)
		}

		experiment.targetRuns++
		if result.Report != nil {
			experiment.targetErrors[errorID].reports[result.Pool] = append(experiment.targetErrors[errorID].reports[result.Pool], string(result.Report))
		}
		experiment.targetErrors[errorID].pools[result.Pool]++
		experiment.targetErrors[errorID].count++
	} else {
		if experiment.extraneousErrors == nil {
			experiment.extraneousErrors = make(map[string]*ErrorInfo)
		}

		if experiment.extraneousErrors[errorID] == nil {
			experiment.extraneousErrors[errorID] = NewErrorInfo(output)
		}

		if experiment.extraneousErrors[errorID].reports[result.Pool] == nil {
			experiment.extraneousErrors[errorID].reports[result.Pool] = make([]string, 0)
		}

		experiment.extraneousRuns++
		if result.Report != nil {
			experiment.extraneousErrors[errorID].reports[result.Pool] = append(experiment.extraneousErrors[errorID].reports[result.Pool], string(result.Report))
		}
		experiment.extraneousErrors[errorID].pools[result.Pool]++
		experiment.extraneousErrors[errorID].count++
	}
}

type BasicExperimentJSON struct {
	Name             string                    `json:"name"`
	Category         string                    `json:"category"`
	ExperimentInfo   ExperimentInfoJSON        `json:"info"`
	DateAdded        string                    `json:"dateAdded"`
	TotalRuns        int                       `json:"totalRuns"`
	SuccessfulRuns   int                       `json:"successfulRuns"`
	TargetRuns       int                       `json:"targetRuns"`
	TargetErrors     map[string]*ErrorInfoJSON `json:"targetErrors"`
	ExtraneousRuns   int                       `json:"extraneousRuns"`
	ExtraneousErrors map[string]*ErrorInfoJSON `json:"extraneousErrors"`
	TrashRuns        int                       `json:"trashRuns"`
	TrashErrors      map[string]*ErrorInfoJSON `json:"trashErrors"`
	IsRunning        bool                      `json:"isRunning"`
}

type ExperimentInfoJSON struct {
	Programs      []*ProgramRepeatJSON `json:"programs"`
	Pools         []int                `json:"pools"`
	TargetErrors  []string             `json:"targetErrors"`
	Repeat        int                  `json:"repeat"`
	AlgorithmFlag int                  `json:"algorithmFlag"`
}

type ErrorInfoJSON struct {
	Error   string           `json:"error"`
	Reports map[int][]string `json:"reports"`
	Pools   map[int]int      `json:"pools"`
	Count   int              `json:"count"`
}

func (experiment *BasicExperiment) JSON() any {
	res := &BasicExperimentJSON{
		Name:             experiment.name,
		Category:         experiment.category,
		DateAdded:        experiment.dateAdded,
		TotalRuns:        experiment.totalRuns,
		SuccessfulRuns:   experiment.successfulRuns,
		TargetRuns:       experiment.targetRuns,
		TargetErrors:     make(map[string]*ErrorInfoJSON),
		ExtraneousRuns:   experiment.extraneousRuns,
		ExtraneousErrors: make(map[string]*ErrorInfoJSON),
		TrashRuns:        experiment.trashRuns,
		TrashErrors:      make(map[string]*ErrorInfoJSON),
		IsRunning:        experiment.isRunning,
	}

	programRepeats := make([]*ProgramRepeatJSON, 0)
	for _, prog := range experiment.programs {
		programRepeats = append(programRepeats, &ProgramRepeatJSON{
			Program: &ProgramJSON{
				ID:        prog.program.id,
				Name:      prog.program.name,
				Prog:      string(prog.program.prog.Serialize()),
				DateAdded: prog.program.dateAdded,
			},
			Repeat: prog.repeat,
		})
	}
	res.ExperimentInfo = ExperimentInfoJSON{
		Programs:      programRepeats,
		Pools:         experiment.pools,
		Repeat:        experiment.repeat,
		TargetErrors:  experiment.targetErrorsMessage,
		AlgorithmFlag: experiment.algorithmFlag,
	}

	for errorID, info := range experiment.targetErrors {
		res.TargetErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	for errorID, info := range experiment.extraneousErrors {
		res.ExtraneousErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	for errorID, info := range experiment.trashErrors {
		res.TrashErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	return res
}
