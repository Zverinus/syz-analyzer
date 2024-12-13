package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
	"github.com/google/syzkaller/syz-analyzer/classfier"
	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

// Statistics realises logic of obtaining and storing data from executions.
type Statistics struct {
	totalRuns       int
	successfulRuns  int
	errorRuns       int
	trashRuns       int
	runningPrograms int
	programs        *map[string]*prog.Prog
	results         map[string]*Result
	dataPath        string
	update          int
	mu              sync.Mutex
}

type Result struct {
	program        string
	name           string
	dateAdded      string
	totalRuns      int
	successfulRuns int
	errorRuns      int
	errors         map[string]*ErrorInfo
	trashRuns      int
	trashErrors    map[string]*ErrorInfo
	isRunning      bool
}

type ErrorInfo struct {
	error   string
	reports map[int][]string
	pools   map[int]int
	count   int
}

func NewResult(program *prog.Prog, name string) *Result {
	return &Result{
		program:     string(program.Serialize()),
		name:        name,
		isRunning:   false,
		errors:      make(map[string]*ErrorInfo),
		trashErrors: make(map[string]*ErrorInfo),
		dateAdded:   time.Now().Format("15:04 02-01-2006"),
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

func NewStatistics(data string, programs *map[string]*prog.Prog, update int) *Statistics {
	stats := &Statistics{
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
			stats.LoadData(file)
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

// LoadData converts and adds json file to current statistics.
func (stats *Statistics) LoadData(jsonFile string) {
	file, err := os.Open(jsonFile)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer file.Close()

	byteValue, _ := io.ReadAll(file)
	file.Close()

	var jsonStats StatisticsJSON
	err = json.Unmarshal(byteValue, &jsonStats)
	if err != nil {
		log.Fatalf("%v", err)
	}

	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns += jsonStats.TotalRuns
	stats.successfulRuns += jsonStats.SuccessfulRuns
	stats.trashRuns += jsonStats.TrashRuns
	stats.errorRuns += jsonStats.ErrorRuns
	for programId, result := range jsonStats.Results {
		if stats.results[programId] == nil {
			stats.results[programId] = &Result{
				program:   result.Program,
				name:      result.Name,
				isRunning: false,
				dateAdded: result.DateAdded,
			}
		}

		currentResult := stats.results[programId]
		currentResult.totalRuns += result.TotalRuns
		currentResult.successfulRuns += result.SuccessfulRuns
		currentResult.errorRuns += result.ErrorRuns
		for errorId, info := range result.Errors {
			if currentResult.errors == nil {
				currentResult.errors = make(map[string]*ErrorInfo)
			}
			if currentResult.errors[errorId] == nil {
				currentResult.errors[errorId] = &ErrorInfo{
					error:   info.Error,
					reports: info.Reports,
					pools:   info.Pools,
					count:   info.Count,
				}
			}
		}
	}
}

// setRunning changes task's isRunning status.
func (stats *Statistics) setRunning(id string, isRunning bool) {
	if stats.results[id] != nil && stats.results[id].isRunning != isRunning {
		if isRunning {
			stats.runningPrograms++
		} else {
			stats.runningPrograms--
		}

		stats.results[id].isRunning = isRunning
	}
}

// deleteTask delete task by id from the statistics.
func (stats *Statistics) deleteTask(taskID string) error {
	stats.mu.Lock()
	defer stats.mu.Unlock()
	if stats.results[taskID] == nil {
		return errors.New("wrong task id. this task doesn't exist")
	}
	stats.setRunning(taskID, false)
	stats.totalRuns -= stats.results[taskID].totalRuns
	stats.successfulRuns -= stats.results[taskID].successfulRuns
	stats.errorRuns -= stats.results[taskID].errorRuns
	stats.trashRuns -= stats.results[taskID].trashRuns
	delete(stats.results, taskID)
	return nil
}

// createTask add new task by id to the statistics.
func (stats *Statistics) createTask(programId string, program *prog.Prog, name string) {
	if stats.results[programId] == nil {
		stats.results[programId] = NewResult(program, name)
	}
	stats.setRunning(programId, true)
}

// addResult processes the result of program execution.
func (stats *Statistics) addResult(result *syz_analyzer.ProgramArgs) {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns++

	programId := result.TaskID
	if stats.results[programId] == nil {
		program := (*stats.programs)[result.TaskID]
		if program == nil {
			return
		}
		stats.results[programId] = NewResult(program, "")
	}

	stats.results[programId].totalRuns++

	if result.Error != nil {
		output := string(result.Error[:])
		errorId := Hash(output)
		isTrash := classfier.IsTrashError(output)
		shlogger.Log("ERROR! " + output + " IsTrash: " + strconv.FormatBool(isTrash) + " string length: " + strconv.Itoa(len(output)))

		if isTrash {
			if stats.results[programId].trashErrors == nil {
				stats.results[programId].trashErrors = make(map[string]*ErrorInfo)
			}

			if stats.results[programId].trashErrors[errorId] == nil {
				stats.results[programId].trashErrors[errorId] = NewErrorInfo(output)
			}

			stats.trashRuns++
			stats.results[programId].trashRuns++

			if stats.results[programId].trashErrors[errorId].reports[result.Pool] == nil {
				stats.results[programId].trashErrors[errorId].reports[result.Pool] = make([]string, 0)
			}

			stats.results[programId].trashErrors[errorId].reports[result.Pool] = append(stats.results[programId].trashErrors[errorId].reports[result.Pool], string(result.Report))
			stats.results[programId].trashErrors[errorId].pools[result.Pool]++
			stats.results[programId].trashErrors[errorId].count++
		} else {
			if stats.results[programId].errors == nil {
				stats.results[programId].errors = make(map[string]*ErrorInfo)
			}

			if stats.results[programId].errors[errorId] == nil {
				stats.results[programId].errors[errorId] = NewErrorInfo(output)
			}

			if stats.results[programId].errors[errorId].reports[result.Pool] == nil {
				stats.results[programId].errors[errorId].reports[result.Pool] = make([]string, 0)
			}

			stats.errorRuns++
			stats.results[programId].errorRuns++
			stats.results[programId].errors[errorId].reports[result.Pool] = append(stats.results[programId].errors[errorId].reports[result.Pool], string(result.Report))
			stats.results[programId].errors[errorId].pools[result.Pool]++
			stats.results[programId].errors[errorId].count++
		}
	} else {
		stats.successfulRuns++
		stats.results[programId].successfulRuns++
	}
}

// Save saves analyse results to the file.
func (stats *Statistics) Save() {
	data := stats.JSON()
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

type StatisticsJSON struct {
	TotalRuns       int
	SuccessfulRuns  int
	ErrorRuns       int
	TrashRuns       int
	RunningPrograms int
	Results         map[string]*ResultJSON
}

type ResultJSON struct {
	Program        string
	Name           string
	DateAdded      string
	TotalRuns      int
	SuccessfulRuns int
	ErrorRuns      int
	Errors         map[string]*ErrorInfoJSON
	TrashRuns      int
	TrashErrors    map[string]*ErrorInfoJSON
	IsRunning      bool
}

type ErrorInfoJSON struct {
	Error   string
	Reports map[int][]string
	Pools   map[int]int
	Count   int
}

// JSON renders the StatisticsJSON object.
func (stats *Statistics) JSON() StatisticsJSON {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	data := StatisticsJSON{
		TotalRuns:       stats.totalRuns,
		SuccessfulRuns:  stats.successfulRuns,
		ErrorRuns:       stats.errorRuns,
		TrashRuns:       stats.trashRuns,
		RunningPrograms: stats.runningPrograms,
		Results:         make(map[string]*ResultJSON),
	}

	for programId, result := range stats.results {
		json := result.JSON()
		data.Results[programId] = &json
	}

	return data
}

// JSON renders the ResultJSON object.
func (result *Result) JSON() ResultJSON {
	res := ResultJSON{
		Program:        result.program,
		Name:           result.name,
		DateAdded:      result.dateAdded,
		TotalRuns:      result.totalRuns,
		SuccessfulRuns: result.successfulRuns,
		ErrorRuns:      result.errorRuns,
		Errors:         make(map[string]*ErrorInfoJSON),
		TrashRuns:      result.trashRuns,
		TrashErrors:    make(map[string]*ErrorInfoJSON),
		IsRunning:      result.isRunning,
	}

	for errorId, info := range result.errors {
		res.Errors[errorId] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}
	for errorId, info := range result.trashErrors {
		res.TrashErrors[errorId] = &ErrorInfoJSON{
			Error:   info.error,
			Reports: info.reports,
			Pools:   info.pools,
			Count:   info.count,
		}
	}

	return res
}
