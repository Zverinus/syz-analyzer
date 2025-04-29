package main

import (
	"errors"
	"math/rand"
	"os"
	"sync"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

type Program struct {
	id        string
	name      string
	dateAdded string
	prog      *prog.Prog
}

type ProgramJSON struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Prog      string `json:"prog"`
	DateAdded string `json:"dateAdded"`
}

type Analyzer struct {
	server       *RPCServer
	manager      *Manager
	target       *prog.Target
	addr         string
	runnerBin    string
	executorBin  string
	statistics   *Statistics
	tasksQueue   *TasksQueue
	tasksQueueMu sync.Mutex
	programs     map[string]*Program
	experiments  map[string]Experiment
}

// initialiseStatistics creates Statistics object.
func (analyzer *Analyzer) initialiseStatistics(flagData string, update int) {
	analyzer.statistics = NewStatistics(analyzer, flagData, update)
}

// initialiseInstances initialises all virtual machines.
func (analyzer *Analyzer) initialiseInstances(pools map[int]*PoolInfo) {
	for _, pool := range pools {
		// TODO: remake existance check
		exists := false
		for _, p := range analyzer.manager.pools {
			if p.config.Name == pool.config.Name {
				exists = true
				break
			}
		}
		if !exists {
			analyzer.manager.createInstancesFromPool(pool)
		}
	}
}

// AddProgramResult gets result of program execution by virtual machine.
func (analyzer *Analyzer) AddProgramResult(args *rpctypes.ProgramArgs) {
	if _, ok := analyzer.experiments[args.ExperimentID]; ok && args.TaskID != "" {
		analyzer.experiments[args.ExperimentID].ProcessResult(args)
	}
}

// IsRunning checks whether task is currently runnings.
func (analyzer *Analyzer) IsRunning(taskID string) bool {
	return analyzer.tasksQueue.contains(taskID)
}

// Pools return json file of current manager state.
func (analyzer *Analyzer) Pools() ManagerJSON {
	return analyzer.manager.JSON()
}

// GetPool returns full info of certain pool.
func (analyzer *Analyzer) GetPool(id int) (*PoolInfoJSON, error) {
	return analyzer.manager.getPool(id)
}

// DownloadBz returns bzImage file of certain pool.
func (analyzer *Analyzer) DownloadBz(id int) (*os.File, error) {
	return analyzer.manager.getBzImage(id)
}

// RunPool starts all vms of certain pool.
func (analyzer *Analyzer) RunPool(poolID int) {
	analyzer.manager.runPool(poolID)
}

// StopPool stops all vms of certain pool.
func (analyzer *Analyzer) StopPool(poolID int) {
	analyzer.manager.stopPool(poolID)
}

// DeletePool stops and deletes data of all vms of certain pool
func (analyzer *Analyzer) DeletePool(poolID int) {
	analyzer.manager.deletePool(poolID)
}

// CreatePool starts a new pool. It buils a new kernel and runs vms with given config.
func (analyzer *Analyzer) CreatePool(newPoolInfo *AddPoolInfo) error {
	log.Logf(0, "Create new pool")
	manager := analyzer.manager
	err := manager.createPool(newPoolInfo)
	if err != nil {
		shlogger.Logf("%v", err)
		return err
	}

	return nil
}

// CopyPool copies existing pool with new config.
func (analyzer *Analyzer) CopyPool(newPoolInfo *CopyPoolInfo) error {
	log.Logf(0, "Copy pool")
	manager := analyzer.manager
	err := manager.copyPool(newPoolInfo)
	if err != nil {
		shlogger.Logf("%v", err)
		return err
	}
	return nil
}

// NextProgram returns next program for execution by virtual machine.
func (analyzer *Analyzer) NextProgram(vmID int) (string, string, []byte, error) {
	analyzer.tasksQueueMu.Lock()

	queue := analyzer.tasksQueue
	if queue.isEmpty(vmID) {
		analyzer.tasksQueueMu.Unlock()
		queue.wait(vmID)
		analyzer.tasksQueueMu.Lock()
	}

	defer analyzer.tasksQueueMu.Unlock()

	task, err := queue.getAndPop(vmID)

	if err != nil {
		return "", "", nil, err
	}
	nextProgram := task.program.Serialize()
	return task.id, task.experimentID, nextProgram, nil
}

func (analyzer *Analyzer) findCrashProgram(poolID, vmID int, error string) {
	manager := analyzer.manager
	pool := manager.pools[poolID]
	shlogger.Logf("Start finding crash program in pool %d vm %d", poolID, vmID)

	analyzer.tasksQueueMu.Lock()
	prevTasksQueue := analyzer.tasksQueue.getAllTasks(vmKey(poolID, vmID))
	pool.isWaitingCrashes = true
	analyzer.tasksQueueMu.Unlock()

	isFinished := false
	for index := range prevTasksQueue {
		task := *prevTasksQueue[len(prevTasksQueue)-index-1]
		cnt := 0

		for i := 500; i > 0; i-- {
			task.isInfinite = false
			task.repeat = i
			analyzer.tasksQueueMu.Lock()
			analyzer.tasksQueue.set(vmKey(poolID, vmID), []*Task{&task})
			analyzer.tasksQueueMu.Unlock()
			rep := <-pool.crashChan
			if rep != nil && rep.Title == error {
				shlogger.Logf("Crash %s in pool: %d vm: %d has been found in task %s", error, poolID, vmID, task.id)
				analyzer.AddProgramResult(&rpctypes.ProgramArgs{
					Pool:         poolID,
					VM:           vmID,
					TaskID:       task.id,
					ExperimentID: task.experimentID,
					Error:        []byte(rep.Title),
					Report:       rep.Report,
				})
				cnt++
				if cnt >= 15 {
					prevTasksQueue = analyzer.tasksQueue.removeIndex(prevTasksQueue, len(prevTasksQueue)-index-1)
					task.isInfinite = true
					task.repeat = -1
					prevTasksQueue = append(prevTasksQueue, &task)
					isFinished = true
					break
				}
			}
		}
		if isFinished {
			break
		}
	}

	analyzer.tasksQueueMu.Lock()
	analyzer.tasksQueue.set(vmKey(poolID, vmID), prevTasksQueue)
	analyzer.tasksQueueMu.Unlock()
	pool.isWaitingCrashes = false

	shlogger.Logf("Finish finding crash program in pool %d vm %d", poolID, vmID)
}

// Experiments implementation functions

func (analyzer *Analyzer) GetPrograms() map[string]ProgramJSON {
	programs := analyzer.programs
	answer := make(map[string]ProgramJSON, 0)

	for hash, program := range programs {
		answer[hash] = ProgramJSON{
			ID:        program.id,
			Name:      program.name,
			Prog:      string(program.prog.Serialize()),
			DateAdded: program.dateAdded,
		}
	}

	return answer
}

func (analyzer *Analyzer) PutProgram(program *ProgramJSON) {
	analyzer.programs[program.ID] = &Program{
		id:        program.ID,
		prog:      loadProgramFromString(analyzer.target, program.Prog)[0],
		name:      program.Name,
		dateAdded: program.DateAdded,
	}
}

func (analyzer *Analyzer) AddPrograms(programs []*prog.Prog, name string) {
	for _, program := range programs {
		programID := ProgramHash(program)
		analyzer.programs[programID] = &Program{
			id:        programID,
			prog:      program,
			name:      name,
			dateAdded: currentTime(),
		}
	}
}

func (analyzer *Analyzer) DeleteProgram(id string) error {
	if _, ok := analyzer.programs[id]; ok {
		delete(analyzer.programs, id)
		return nil
	} else {
		return errors.New("program " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) CreateExperiment(
	name string,
	programs []string,
	repeats []int,
	pools []int,
	targetErrors []string,
	repeat int,
	algorithmFlag int,
) error {
	progs := make([]*ProgramRepeat, 0)
	for i, programID := range programs {
		progs = append(progs, &ProgramRepeat{
			program: &Program{
				id:        programID,
				prog:      analyzer.programs[programID].prog,
				name:      analyzer.programs[programID].name,
				dateAdded: analyzer.programs[programID].dateAdded,
			},
			repeat: repeats[i],
		})
	}
	experiment := NewExperiment(analyzer, name, progs, pools, targetErrors, repeat, algorithmFlag)
	if _, ok := analyzer.experiments[name]; ok {
		return errors.New("experiment " + name + " is already exists")
	}
	analyzer.experiments[name] = experiment
	return nil
}

func (analyzer *Analyzer) CreateBisectExperiment(
	name string,
	programs []string,
	repeats []int,
	repeat int,
	errorMessage string,
	link string,
	goodCommit string,
	badCommit string,
	kernelConfig string,
	procs int,
	count int,
	cpu int,
	memory int,
) error {
	progs := make([]*ProgramRepeat, 0)
	for i, programID := range programs {
		progs = append(progs, &ProgramRepeat{
			program: &Program{
				id:        programID,
				prog:      analyzer.programs[programID].prog,
				name:      analyzer.programs[programID].name,
				dateAdded: analyzer.programs[programID].dateAdded,
			},
			repeat: repeats[i],
		})
	}
	experiment, err := NewBisectExperiment(analyzer, name, progs, repeat, errorMessage, link, goodCommit, badCommit, kernelConfig, procs, count, cpu, memory)
	if err != nil {
		return errors.New("experiment " + name + " can't be created: " + err.Error())
	}
	if _, ok := analyzer.experiments[name]; ok {
		return errors.New("experiment " + name + " is already exists")
	}
	analyzer.experiments[name] = experiment
	return nil
}

func (analyzer *Analyzer) GetBisectExperiment(id string) (*BisectExperimentJSON, error) {
	data := analyzer.experiments[id].JSON()
	if ans, ok := data.(*BisectExperimentJSON); ok {
		return ans, nil
	} else {
		return nil, errors.New("bisect experiment " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) GetExperiment(id string) (*BasicExperimentJSON, error) {
	data := analyzer.experiments[id].JSON()
	if ans, ok := data.(*BasicExperimentJSON); ok {
		return ans, nil
	} else {
		return nil, errors.New("basic experiment " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) Stats(category string) map[string]any {
	experiments := make(map[string]any, 0)
	for experimentID, experiment := range analyzer.experiments {
		if category == "" || experiment.Type() == category {
			experiments[experimentID] = experiment.JSON()
		}
	}

	return experiments
}

func (analyzer *Analyzer) RunExperiment(id string) error {
	if experiment, ok := analyzer.experiments[id]; ok {
		experiment.Run()
		return nil
	} else {
		return errors.New("experiment " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) StopExperiment(id string) error {
	if experiment, ok := analyzer.experiments[id]; ok {
		experiment.Stop()
		return nil
	} else {
		return errors.New("experiment " + id + " doesn't exist")
	}
}

func (analyzer *Analyzer) DeleteExperiment(id string) error {
	err := analyzer.StopExperiment(id)
	if err != nil {
		return err
	}
	delete(analyzer.experiments, id)
	return nil
}

// Save saves current data to file, if defined
func (analyzer *Analyzer) Save() error {
	if analyzer.statistics.dataPath == "" {
		return errors.New("data file wasn't declared. Can't save statistics")
	}

	analyzer.statistics.Save()

	return nil
}

func (analyzer *Analyzer) Mutate(program *Program) Program {
	newProgram := *program
	// TODO: make it normal distributed
	for i, call := range program.prog.Calls {
		failNth := call.Props.FailNth
		if failNth > 0 {
			failNth = int(rand.Intn(2 * failNth))
		}
		newProgram.prog.Calls[i].Props.FailNth = failNth
	}
	return newProgram
}
