package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
	"io"
	"os"
	"sync"
)

// Statistics realises logic of obtaining and storing data from executions.
type Statistics struct {
	totalRuns      int
	successfulRuns int
	errorRuns      int
	programs       *map[string]*prog.Prog
	results        map[string]*Result
	statsWrite     io.Writer
	pools          int
	mu             sync.Mutex
}

type Result struct {
	program        string
	totalRuns      int
	successfulRuns int
	errorRuns      int
	errors         map[string]*ErrorInfo
}
type ErrorInfo struct {
	error string
	pools []int
	count int
}

func initStatistics(pools int, sw io.Writer, programs *map[string]*prog.Prog) *Statistics {
	stats := &Statistics{
		results:    make(map[string]*Result),
		programs:   programs,
		statsWrite: sw,
		pools:      pools,
	}

	return stats
}

// loadDataFromJSON converts and adds json file to current statistics.
func (stats *Statistics) loadDataFromJSON(path string) {
	jsonFile, err := os.Open(path)
	if err != nil {
		log.Fatalf("bad path to json file: %v", err)
	}
	defer jsonFile.Close()

	byteValue, _ := io.ReadAll(jsonFile)

	var jsonStats StatisticsJSON

	err = json.Unmarshal(byteValue, &jsonStats)
	if err != nil {
		log.Fatalf("can't read json file: %v", err)
	}

	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns += jsonStats.TotalRuns
	stats.successfulRuns += jsonStats.SuccessfulRuns
	stats.errorRuns += jsonStats.ErrorRuns
	for programId, result := range jsonStats.Results {
		if stats.results[programId] == nil {
			stats.results[programId] = &Result{
				program: result.Program,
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
					error: info.Error,
				}
			}
			currentError := currentResult.errors[errorId]
			currentError.count += info.Count
		}
	}
}

// addResult processes the  result of program execution.
func (stats *Statistics) addResult(result *syz_analyzer.ProgramArgs) {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	stats.totalRuns++

	program := (*stats.programs)[result.TaskID]
	programId := result.TaskID
	if stats.results[programId] == nil {
		stats.results[programId] = &Result{
			program: string(program.Serialize()),
		}
	}

	stats.results[programId].totalRuns++

	if result.Error != nil {
		output := string(result.Error[:])
		errorId := getHash(output)

		if stats.results[programId].errors == nil {
			stats.results[programId].errors = make(map[string]*ErrorInfo)
		}

		if stats.results[programId].errors[errorId] == nil {
			stats.results[programId].errors[errorId] = &ErrorInfo{
				error: output,
				pools: make([]int, stats.pools),
			}
		}

		stats.errorRuns++
		stats.results[programId].errorRuns++
		stats.results[programId].errors[errorId].pools[result.Pool]++
		stats.results[programId].errors[errorId].count++
	} else {
		stats.successfulRuns++
		stats.results[programId].successfulRuns++
	}
}

// printStatistics prints analyse results to the io.Writer.
func (stats *Statistics) printStatistics() {
	stats.mu.Lock()
	defer stats.mu.Unlock()

	for programId, result := range stats.results {
		fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
		fmt.Fprintf(stats.statsWrite, "Statistics of program: %s\n", programId)
		fmt.Fprintf(stats.statsWrite, "Total runs: %d\n", result.totalRuns)
		fmt.Fprintf(stats.statsWrite, "Successful runs: %d\n", result.successfulRuns)
		fmt.Fprintf(stats.statsWrite, "Error runs: %d\n", result.errorRuns)
		fmt.Fprintf(stats.statsWrite, "Percentage of successful runs: %.2f%%\n", float64(result.successfulRuns*100)/float64(result.totalRuns))
		if stats.results[programId].errors == nil {
			continue
		}
		fmt.Fprintf(stats.statsWrite, "Errors while executing:\n")
		for _, info := range result.errors {
			fmt.Fprintf(stats.statsWrite, "	This error occurs: %d times\n", info.count)
			for id, pool := range info.pools {
				if pool == 0 {
					continue
				}
				fmt.Fprintf(stats.statsWrite, "		In pool %d: %d times\n", id, pool)
			}
			fmt.Fprintf(stats.statsWrite, "	Error: \n%s\n", info.error)
		}
	}
	fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
	fmt.Fprintf(stats.statsWrite, "Statistics summary\n")
	fmt.Fprintf(stats.statsWrite, "Total runs: %d\n", stats.totalRuns)
	fmt.Fprintf(stats.statsWrite, "Successful runs: %d\n", stats.successfulRuns)
	fmt.Fprintf(stats.statsWrite, "Error runs: %d\n", stats.errorRuns)
	fmt.Fprintf(stats.statsWrite, "Percentage of successful runs: %.2f%%\n", float64(stats.successfulRuns*100)/float64(stats.totalRuns))
	if stats.errorRuns == 0 {
		return
	}
	fmt.Fprintf(stats.statsWrite, "Errors while executing:\n")
	for programId, result := range stats.results {
		if result.errors == nil {
			continue
		}
		fmt.Fprintf(stats.statsWrite, "	Errors for program: %s\n", programId)
		for _, res := range result.errors {
			fmt.Fprintf(stats.statsWrite, "		This error occurs: %d times\n", res.count)
			for id, pool := range res.pools {
				if pool == 0 {
					continue
				}

				fmt.Fprintf(stats.statsWrite, "			In pool %d: %d times\n", id, pool)
			}
			fmt.Fprintf(stats.statsWrite, "		Error: \n%s\n", res.error)
		}
	}
	fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
}

// getHash returns a sha256 hash of the string.
func getHash(key string) string {
	hasher := sha256.New()
	hasher.Write([]byte(key))
	hash := base64.URLEncoding.EncodeToString(hasher.Sum(nil))
	return hash
}

// getHash returns a sha256 hash of the program.
func getProgramHash(program *prog.Prog) string {
	hasher := sha256.New()
	hasher.Write(program.Serialize())
	hash := base64.URLEncoding.EncodeToString(hasher.Sum(nil))
	return hash
}
