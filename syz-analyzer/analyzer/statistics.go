package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/google/syzkaller/vm"
)

// Statistics realises logic of obtaining and storing data from executions.
type Statistics struct {
	analyzer *Analyzer
	dataPath string
	update   int
}

func NewStatistics(analyzer *Analyzer, data string, update int) *Statistics {
	stats := &Statistics{
		analyzer: analyzer,
		update:   update,
		dataPath: data,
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

type StatisticsJSON struct {
	Experiments map[string]any `json:"experiments"`
}

type ProgramRepeatJSON struct {
	Program *ProgramJSON `json:"program"`
	Repeat  int          `json:"repeat"`
}

// JSON renders the StatisticsJSON object.
func (stats *Statistics) JSON() StatisticsJSON {

	data := StatisticsJSON{
		Experiments: map[string]any{},
	}

	for experimentID, experiment := range stats.analyzer.experiments {
		json := experiment.JSON()
		data.Experiments[experimentID] = &json
	}

	return data
}

type DataJSON struct {
	Statistics StatisticsJSON `json:"statistics"`
	Programs   []ProgramJSON  `json:"programs"`
	Manager    ManagerJSON    `json:"manager"`
}

func (stats *Statistics) ParseData(jsonFile string) {
	file, err := os.Open(jsonFile)
	if err != nil {
		log.Fatalf("data open failed: %v", err)
	}
	defer file.Close()

	byteValue, _ := io.ReadAll(file)
	file.Close()

	var data DataJSON
	err = json.Unmarshal(byteValue, &data)
	if err != nil {
		log.Logf(0, "data read failed: %v", err)
		if err == io.EOF {
			return
		}
	}

	stats.ParseManager(data.Manager)
	stats.ParsePrograms(data.Programs)
	stats.ParseStats(data.Statistics)
}

func (stats *Statistics) fromJSON(prog *ProgramRepeatJSON) *ProgramRepeat {
	return &ProgramRepeat{
		program: &Program{
			id:        prog.Program.ID,
			name:      prog.Program.Name,
			prog:      loadProgramFromString(stats.analyzer.target, prog.Program.Prog)[0],
			dateAdded: prog.Program.DateAdded,
		},
		repeat: prog.Repeat,
	}
}

// ParseStats converts and adds json file to current statistics.
func (stats *Statistics) ParseStats(jsonStats StatisticsJSON) {
	for experimentID, exprData := range jsonStats.Experiments {
		var jsonMap map[string]any
		exprJson, err := json.Marshal(exprData)
		if err != nil {
			shlogger.Logf("%v", err)
		}

		err = json.Unmarshal(exprJson, &jsonMap)
		if err != nil {
			shlogger.Logf("%v", err)
		}
		category := jsonMap["category"].(string)

		if category == ExpBasic {
			var data BasicExperimentJSON
			err = json.Unmarshal(exprJson, &data)
			if err != nil {
				shlogger.Logf("%v", err)
			}

			programs := make([]*ProgramRepeat, 0)
			for _, prog := range data.ExperimentInfo.Programs {
				programs = append(programs, stats.fromJSON(prog))
			}
			experiment := NewExperiment(
				stats.analyzer,
				data.Name,
				programs,
				data.ExperimentInfo.Pools,
				data.ExperimentInfo.TargetErrors,
				data.ExperimentInfo.Repeat,
				data.ExperimentInfo.AlgorithmFlag,
			)

			experiment.totalRuns = data.TotalRuns
			experiment.successfulRuns = data.SuccessfulRuns
			experiment.targetRuns = data.TargetRuns
			experiment.targetErrors = make(map[string]*ErrorInfo)
			for errorID, errorInfo := range data.TargetErrors {
				experiment.targetErrors[errorID] = &ErrorInfo{
					error:   errorInfo.Error,
					reports: errorInfo.Reports,
					pools:   errorInfo.Pools,
					count:   errorInfo.Count,
				}
			}
			experiment.extraneousRuns = data.ExtraneousRuns
			experiment.extraneousErrors = make(map[string]*ErrorInfo)
			for errorID, errorInfo := range data.ExtraneousErrors {
				experiment.extraneousErrors[errorID] = &ErrorInfo{
					error:   errorInfo.Error,
					reports: errorInfo.Reports,
					pools:   errorInfo.Pools,
					count:   errorInfo.Count,
				}
			}
			experiment.trashRuns = data.TrashRuns
			experiment.trashErrors = make(map[string]*ErrorInfo)
			for errorID, errorInfo := range data.TrashErrors {
				experiment.trashErrors[errorID] = &ErrorInfo{
					error:   errorInfo.Error,
					reports: errorInfo.Reports,
					pools:   errorInfo.Pools,
					count:   errorInfo.Count,
				}
			}
			experiment.dateAdded = data.DateAdded
			experiment.isRunning = data.IsRunning

			stats.analyzer.experiments[experimentID] = experiment
			if experiment.isRunning {
				experiment.Run()
			}
		} else if category == ExpBisect {
			var data BisectExperimentJSON
			err = json.Unmarshal(exprJson, &data)
			if err != nil {
				shlogger.Logf("%v", err)
			}

			programs := make([]*ProgramRepeat, 0)
			for _, prog := range data.Programs {
				programs = append(programs, stats.fromJSON(prog))
			}

			// TODO: fix cpu and memory read
			experiment, err := NewBisectExperiment(
				stats.analyzer,
				data.Name,
				programs,
				data.Repeat,
				data.TargetError,
				data.Link,
				data.GoodCommit,
				data.BadCommit,
				data.KernelConfig,
				data.Procs,
				data.Count,
				2,
				1024,
			)
			if err != nil {
				shlogger.Logf("error in parsing experiment %s: %++v", experimentID, err)
				continue
			}

			experiment.results = make([]*BisectResult, 0)
			for _, result := range data.Results {
				experiment.results = append(
					experiment.results,
					&BisectResult{
						commit:  result.Commit,
						status:  result.Status,
						message: result.Message,
					},
				)
			}
			experiment.status = data.Status
			experiment.isRunning = data.IsRunning

			stats.analyzer.experiments[experimentID] = experiment
			if experiment.isRunning {
				experiment.Run()
			}
		} else {
			shlogger.Logf("[WARNING] unknown experiment type in experiment parsing with id %s", experimentID)
		}
	}
}

func (stats *Statistics) ParsePrograms(programs []ProgramJSON) {
	analyzer := stats.analyzer
	for _, program := range programs {
		analyzer.PutProgram(&program)
	}
}

func (stats *Statistics) ParseManager(managerJSON ManagerJSON) {
	manager := stats.analyzer.manager
	for id, pool := range managerJSON.Pools {
		if _, ok := manager.pools[id]; ok {
			continue
		}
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

		newPool.dateAdded = pool.DateAdded
		newPool.category = pool.Category
		newPool.link = pool.Link
		newPool.commit = pool.Commit

		manager.pools[id] = newPool
		newPool.status = pool.Status
		newPool.errorMessage = pool.ErrorMessage
		if newPool.status == MStatusRunning {
			manager.runPool(id)
		}

		if newPool.status == MStatusCreated ||
			newPool.status == MStatusCloning ||
			newPool.status == MStatusBuilding {
			newPool.status = MStatusError
			newPool.errorMessage = "Pool creation was interrupted"
		}
	}
	manager.poolsCounter = managerJSON.PoolsCounter
	manager.imagesCounter = managerJSON.ImagesCounter
	if managerJSON.LoadedKernels != nil {
		manager.loadedKernels = managerJSON.LoadedKernels
	}
	if managerJSON.KernelsNumber != nil {
		manager.kernelsNumber = managerJSON.KernelsNumber
	}

}

// Save saves analyse results to the file.
func (stats *Statistics) Save() {
	statistics := stats.JSON()
	programs := make([]ProgramJSON, 0)
	for _, prog := range stats.analyzer.programs {
		programs = append(programs, ProgramJSON{
			ID:        prog.id,
			Name:      prog.name,
			Prog:      string(prog.prog.Serialize()),
			DateAdded: prog.dateAdded,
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
