package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/rpctypes"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

// Statistics realises logic of obtaining and storing data from executions.
type Statistics struct {
	analyzer           *Analyzer
	totalRuns          int
	successfulRuns     int
	targetRuns         int
	extraneousRuns     int
	trashRuns          int
	runningExperiments int
	programs           *map[string]*Program
	results            map[string]*Result
	dataPath           string
	update             int
	mu                 sync.Mutex
}

type Result struct {
	name             string
	experimentInfo   *ExperimentInfo
	dateAdded        string
	totalRuns        int
	successfulRuns   int
	targetRuns       int
	targetErrors     map[string]*ErrorInfo
	extraneousRuns   int
	extraneousErrors map[string]*ErrorInfo
	trashRuns        int
	trashErrors      map[string]*ErrorInfo
	isRunning        bool
}

type ExperimentInfo struct {
	programs      []*ProgramRepeat
	pools         []int
	targetErrors  []string
	repeat        int
	algorithmFlag int
}

type ErrorInfo struct {
	error   string
	reports map[int][]string
	pools   map[int]int
	count   int
}

func NewResult(name string, experimentInfo *ExperimentInfo) *Result {
	return &Result{
		name:             name,
		experimentInfo:   experimentInfo,
		isRunning:        false,
		targetErrors:     make(map[string]*ErrorInfo),
		extraneousErrors: make(map[string]*ErrorInfo),
		trashErrors:      make(map[string]*ErrorInfo),
		dateAdded:        time.Now().Format("15:04 02-01-2006"),
	}
}

func NewErrorInfo(error string) *ErrorInfo {
	return &ErrorInfo{
		count:   0,
		error:   error,
		pools:   make(map[int]int),
		reports: make(map[int][]string),
	}
}

func NewStatistics(analyzer *Analyzer, data string, programs *map[string]*Program, update int) *Statistics {
	stats := &Statistics{
		analyzer: analyzer,
		results:  make(map[string]*Result),
		programs: programs,
		update:   update,
		dataPath: "",
	}

	if data != "" {
		currentDir, err := filepath.Abs(filepath.Dir(os.Args[0]))
		if err != nil {
			log.Fatalf("failed to create stats file: %v", err)
		}
		file := filepath.Join(currentDir, data)
		stats.dataPath = file
		if _, err = os.Stat(file); err != nil {
			_, err = os.Create(file)
			if err != nil {
				log.Fatalf("failed to create stats file: %v", err)
			}
		} else {
			stats.ParseData(file)
		}
	}

	if update > 0 {
		go func() {
			for range time.Tick(time.Duration(update) * time.Second) {
				stats.Save()
			}
		}()
	}

	return stats
}

// setRunning changes task's isRunning status.
func (stats *Statistics) setRunning(id string, isRunning bool) {
	if stats.results[id] != nil && stats.results[id].isRunning != isRunning {
		if isRunning {
			stats.runningExperiments++
		} else {
			stats.runningExperiments--
		}

		stats.results[id].isRunning = isRunning
	}
}

// addExperiment creates a new experiment in statistics
func (stats *Statistics) addExperiment(name string, programs []*ProgramRepeat, pools []int, targetErrors []string, repeat int, algorithmFlag int) error {
	if stats.results[name] != nil {
		log.Errorf("experiment %s has been already added to the statistics", name)
		shlogger.Logf("[ERROR] experiment %s has been already added to the statistics", name)
		return errors.New("experiment " + name + " has been already added to the statistics")
	}

	stats.results[name] = NewResult(name, &ExperimentInfo{
		programs:      programs,
		pools:         pools,
		targetErrors:  targetErrors,
		repeat:        repeat,
		algorithmFlag: algorithmFlag,
	})
	return nil
}

// deleteExperiment delete task by id from the statistics.
func (stats *Statistics) deleteExperiment(id string) error {
	stats.mu.Lock()
	defer stats.mu.Unlock()
	if stats.results[id] == nil {
		return errors.New("wrong experiment id. this task doesn't exist")
	}
	stats.setRunning(id, false)
	stats.totalRuns -= stats.results[id].totalRuns
	stats.successfulRuns -= stats.results[id].successfulRuns
	stats.targetRuns -= stats.results[id].targetRuns
	stats.extraneousRuns -= stats.results[id].extraneousRuns
	stats.trashRuns -= stats.results[id].trashRuns
	delete(stats.results, id)
	return nil
}

// addResult processes the result of program execution.
func (stats *Statistics) addResult(result *rpctypes.ProgramArgs) {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns++

	programID := result.TaskID
	experimentID := result.ExperimentID
	targetErrors := &stats.results[experimentID].experimentInfo.targetErrors
	log.Logf(0, "NEW RESULT %s of %s", programID, experimentID)
	if stats.results[experimentID] == nil {
		log.Errorf("Statistics: %s doesn't exist", experimentID)
		return
	}

	stats.results[experimentID].totalRuns++

	if result.Error != nil {
		output := string(result.Error[:])
		errorID := Hash(output)
		isTrash := classfier.IsTrashError(output)
		isTarget := classfier.IsTargetError(targetErrors, output)
		shlogger.Logf("ERROR! %s | IsTrash: %t | string length: %d", output, isTrash, len(output))

		if isTrash {
			if stats.results[experimentID].trashErrors == nil {
				stats.results[experimentID].trashErrors = make(map[string]*ErrorInfo)
			}

			if stats.results[experimentID].trashErrors[errorID] == nil {
				stats.results[experimentID].trashErrors[errorID] = NewErrorInfo(output)
			}

			stats.trashRuns++
			stats.results[experimentID].trashRuns++

			if stats.results[experimentID].trashErrors[errorID].reports[result.Pool] == nil {
				stats.results[experimentID].trashErrors[errorID].reports[result.Pool] = make([]string, 0)
			}

			if result.Report != nil {
				stats.results[experimentID].trashErrors[errorID].reports[result.Pool] = append(stats.results[experimentID].trashErrors[errorID].reports[result.Pool], string(result.Report))
			}
			stats.results[experimentID].trashErrors[errorID].pools[result.Pool]++
			stats.results[experimentID].trashErrors[errorID].count++
		} else if isTarget {
			if stats.results[experimentID].targetErrors == nil {
				stats.results[experimentID].targetErrors = make(map[string]*ErrorInfo)
			}

			if stats.results[experimentID].targetErrors[errorID] == nil {
				stats.results[experimentID].targetErrors[errorID] = NewErrorInfo(output)
			}

			if stats.results[experimentID].targetErrors[errorID].reports[result.Pool] == nil {
				stats.results[experimentID].targetErrors[errorID].reports[result.Pool] = make([]string, 0)
			}

			stats.targetRuns++
			stats.results[experimentID].targetRuns++
			if result.Report != nil {
				stats.results[experimentID].targetErrors[errorID].reports[result.Pool] = append(stats.results[experimentID].targetErrors[errorID].reports[result.Pool], string(result.Report))
			}
			stats.results[experimentID].targetErrors[errorID].pools[result.Pool]++
			stats.results[experimentID].targetErrors[errorID].count++
		} else {
			if stats.results[experimentID].extraneousErrors == nil {
				stats.results[experimentID].extraneousErrors = make(map[string]*ErrorInfo)
			}

			if stats.results[experimentID].extraneousErrors[errorID] == nil {
				stats.results[experimentID].extraneousErrors[errorID] = NewErrorInfo(output)
			}

			if stats.results[experimentID].extraneousErrors[errorID].reports[result.Pool] == nil {
				stats.results[experimentID].extraneousErrors[errorID].reports[result.Pool] = make([]string, 0)
			}

			stats.extraneousRuns++
			stats.results[experimentID].extraneousRuns++
			if result.Report != nil {
				stats.results[experimentID].extraneousErrors[errorID].reports[result.Pool] = append(stats.results[experimentID].extraneousErrors[errorID].reports[result.Pool], string(result.Report))
			}
			stats.results[experimentID].extraneousErrors[errorID].pools[result.Pool]++
			stats.results[experimentID].extraneousErrors[errorID].count++
		}
	} else {
		stats.successfulRuns++
		stats.results[experimentID].successfulRuns++
	}
}

type StatisticsJSON struct {
	TotalRuns          int                    `json:"totalRuns"`
	SuccessfulRuns     int                    `json:"successfulRuns"`
	TargetRuns         int                    `json:"targetRuns"`
	ExtraneousRuns     int                    `json:"extraneousRuns"`
	TrashRuns          int                    `json:"trashRuns"`
	RunningExperiments int                    `json:"runningExperiments"`
	Results            map[string]*ResultJSON `json:"results"`
}

type ResultJSON struct {
	Name             string                    `json:"name"`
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

type ProgramRepeatJSON struct {
	Program *ProgramJSON `json:"program"`
	Repeat  int          `json:"repeat"`
}

type ErrorInfoJSON struct {
	Error   string           `json:"error"`
	Reports map[int][]string `json:"reports"`
	Pools   map[int]int      `json:"pools"`
	Count   int              `json:"count"`
}

// JSON renders the StatisticsJSON object.
func (stats *Statistics) JSON() StatisticsJSON {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	data := StatisticsJSON{
		TotalRuns:          stats.totalRuns,
		SuccessfulRuns:     stats.successfulRuns,
		TargetRuns:          stats.targetRuns,
		ExtraneousRuns:     stats.extraneousRuns,
		TrashRuns:          stats.trashRuns,
		RunningExperiments: stats.runningExperiments,
		Results:            make(map[string]*ResultJSON),
	}

	for experimentID, result := range stats.results {
		json := result.JSON()
		data.Results[experimentID] = &json
	}

	return data
}

// JSON renders the ResultJSON object.
func (result *Result) JSON() ResultJSON {
	res := ResultJSON{
		Name:             result.name,
		DateAdded:        result.dateAdded,
		TotalRuns:        result.totalRuns,
		SuccessfulRuns:   result.successfulRuns,
		TargetRuns:       result.targetRuns,
		TargetErrors:     make(map[string]*ErrorInfoJSON),
		ExtraneousRuns:   result.extraneousRuns,
		ExtraneousErrors: make(map[string]*ErrorInfoJSON),
		TrashRuns:        result.trashRuns,
		TrashErrors:      make(map[string]*ErrorInfoJSON),
		IsRunning:        result.isRunning,
	}

	programRepeats := make([]*ProgramRepeatJSON, 0)
	for _, prog := range result.experimentInfo.programs {
		programRepeats = append(programRepeats, &ProgramRepeatJSON{
			Program: &ProgramJSON{
				ID:   prog.program.id,
				Name: prog.program.name,
				Prog: string(prog.program.prog.Serialize()),
			},
			Repeat: prog.repeat,
		})
	}
	res.ExperimentInfo = ExperimentInfoJSON{
		Programs:      programRepeats,
		Pools:         result.experimentInfo.pools,
		Repeat:        result.experimentInfo.repeat,
		TargetErrors:  result.experimentInfo.targetErrors,
		AlgorithmFlag: result.experimentInfo.algorithmFlag,
	}

	for errorID, info := range result.targetErrors {
		res.TargetErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	for errorID, info := range result.extraneousErrors {
		res.ExtraneousErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	for errorID, info := range result.trashErrors {
		res.TrashErrors[errorID] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	return res
}

type DataJSON struct {
	Statistics StatisticsJSON `json:"statistics"`
	Programs   []ProgramJSON  `json:"programs"`
	Manager    ManagerJSON    `json:"manager"`
}

func (stats *Statistics) ParseData(jsonFile string) {
	// TODO: rewrite it
	file, err := os.Open(jsonFile)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer file.Close()

	byteValue, _ := io.ReadAll(file)
	file.Close()

	var data DataJSON
	err = json.Unmarshal(byteValue, &data)
	if err != nil {
		log.Fatalf("%v", err)
	}

	stats.ParseStats(data.Statistics)
	stats.ParsePrograms(data.Programs)
	stats.ParseManager(data.Manager)
}

// ParseStats converts and adds json file to current statistics.
func (stats *Statistics) ParseStats(jsonStats StatisticsJSON) {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns += jsonStats.TotalRuns
	stats.successfulRuns += jsonStats.SuccessfulRuns
	stats.trashRuns += jsonStats.TrashRuns
	stats.targetRuns += jsonStats.TargetRuns
	stats.extraneousRuns += jsonStats.ExtraneousRuns
	for experimentID, result := range jsonStats.Results {
		if stats.results[experimentID] == nil {
			info := jsonStats.Results[experimentID].ExperimentInfo
			programs := make([]*ProgramRepeat, 0)
			for _, prog := range info.Programs {
				programs = append(programs, &ProgramRepeat{
					program: &Program{
						name: prog.Program.Name,
						prog: loadProgramFromString(stats.analyzer.target, prog.Program.Prog)[0],
					},
					repeat: prog.Repeat,
				})
			}
			// TODO: rewrite it
			experiment := NewExperiment(stats.analyzer, experimentID, programs, info.Pools, info.TargetErrors, info.Repeat, info.AlgorithmFlag)
			stats.analyzer.experiments[experimentID] = experiment
			stats.results[experimentID] = &Result{
				name: result.Name,
				experimentInfo: &ExperimentInfo{
					programs:      programs,
					pools:         info.Pools,
					targetErrors:  info.TargetErrors,
					repeat:        info.Repeat,
					algorithmFlag: info.AlgorithmFlag,
				},
				isRunning: false,
				dateAdded: result.DateAdded,
			}
		}

		currentResult := stats.results[experimentID]
		currentResult.totalRuns += result.TotalRuns
		currentResult.successfulRuns += result.SuccessfulRuns
		currentResult.targetRuns += result.TargetRuns
		currentResult.extraneousRuns += result.ExtraneousRuns
		for errorId, info := range result.TargetErrors {
			if currentResult.targetErrors == nil {
				currentResult.targetErrors = make(map[string]*ErrorInfo)
			}
			if currentResult.targetErrors[errorId] == nil {
				currentResult.targetErrors[errorId] = &ErrorInfo{
					error:   info.Error,
					reports: info.Reports,
					pools:   info.Pools,
					count:   info.Count,
				}
			}
		}

		for errorId, info := range result.ExtraneousErrors {
			if currentResult.extraneousErrors == nil {
				currentResult.extraneousErrors = make(map[string]*ErrorInfo)
			}
			if currentResult.extraneousErrors[errorId] == nil {
				currentResult.extraneousErrors[errorId] = &ErrorInfo{
					error:   info.Error,
					reports: info.Reports,
					pools:   info.Pools,
					count:   info.Count,
				}
			}
		}
	}
}

func (stats *Statistics) ParsePrograms(programs []ProgramJSON) {
	analyzer := stats.analyzer
	for _, program := range programs {
		progs := loadProgramFromString(analyzer.target, program.Prog)
		analyzer.AddPrograms(progs, program.Name)
	}
}

func (stats *Statistics) ParseManager(managerJSON ManagerJSON) {
	manager := stats.analyzer.manager
	for id, pool := range managerJSON.Pools {
		var err error
		newPool := NewPoolInfo()
		configData, err := json.Marshal(pool.Config)
		if err != nil {
			log.Fatalf("failed to marshal config data for pool %d: %v", id, err)
		}
		config, err := mgrconfig.LoadData(configData)
		if err != nil {
			log.Fatalf("failed to load config data for pool %d: %v", id, err)
		}
		newPool.config = config
		newPool.pool, err = vm.Create(config, manager.debug)
		if err != nil {
			log.Fatalf("failed to create vm for pool %d: %v", id, err)
		}
		newPool.reporter, err = report.NewReporter(config)
		if err != nil {
			log.Fatalf("failed to create reporter for pool %d: %v", id, err)
		}

		manager.pools[id] = newPool
		newPool.status = pool.Status
		newPool.errorMessage = pool.ErrorMessage
		if newPool.status == M_STATUS_RUNNING {
			manager.runPool(id)
		}
	}
	manager.poolsCounter = managerJSON.PoolsCounter
	manager.imagesCounter = managerJSON.ImagesCounter
	manager.loadedKernels = managerJSON.LoadedKernels
	manager.kernelsNumber = managerJSON.KernelsNumber

}

// Save saves analyse results to the file.
func (stats *Statistics) Save() {
	statistics := stats.JSON()
	programs := make([]ProgramJSON, 0)
	for _, prog := range *stats.programs {
		programs = append(programs, ProgramJSON{
			ID:   prog.id,
			Name: prog.name,
			Prog: string(prog.prog.Serialize()),
		})
	}
	manager := stats.analyzer.manager.JSON()
	data := DataJSON{
		Statistics: statistics,
		Programs:   programs,
		Manager:    manager,
	}
	jsonData, err := json.MarshalIndent(data, "", "\t")
	if err != nil {
		log.Errorf("can't save data to json: %v", err)
	}

	stats.mu.Lock()
	defer stats.mu.Unlock()

	sw, err := os.Create(stats.dataPath)
	if err != nil {
		log.Errorf("%v", err)
	}

	_, err = sw.Write(jsonData)
	if err != nil {
		log.Errorf("%v", err)
	}
	sw.Close()
}
