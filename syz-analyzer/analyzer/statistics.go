package main

import (
	"fmt"
	syz_analyzer "github.com/google/syzkaller/syz-analyzer"
	"io"
)

type Statistics struct {
	total      map[int64]int
	successful map[int64]int
	results    map[int64]map[string]*ExecResult
	programs   []string
	statsWrite io.Writer
	pools      int
}

type ExecResult struct {
	pools []int
	count int
}

func initStatistics(pools int, sw io.Writer, programs *[]string) *Statistics {
	stats := &Statistics{
		total:      make(map[int64]int),
		successful: make(map[int64]int),
		results:    make(map[int64]map[string]*ExecResult),
		programs:   *programs,
		statsWrite: sw,
		pools:      pools,
	}

	return stats
}

func (stats *Statistics) addResult(result *syz_analyzer.ProgramArgs) {
	stats.total[result.TaskID]++
	if result.Error != nil {
		output := string(result.Error[:])
		if stats.results[result.TaskID] == nil {
			stats.results[result.TaskID] = make(map[string]*ExecResult)
		}
		if stats.results[result.TaskID][output] == nil {
			stats.results[result.TaskID][output] = &ExecResult{
				pools: make([]int, stats.pools),
			}
		}

		stats.results[result.TaskID][output].pools[result.Pool]++
		stats.results[result.TaskID][output].count++
	} else {
		stats.successful[result.TaskID]++
	}
}

func (stats *Statistics) printStatistics() {
	total := 0
	successful := 0
	fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
	fmt.Fprintf(stats.statsWrite, "Code of each program (index -> code)")
	for programId, program := range stats.programs {
		fmt.Fprintf(stats.statsWrite, "%d -> \n%s\n", programId, program)
	}
	for taskId := range stats.total {
		total += stats.total[taskId]
		successful += stats.successful[taskId]
		fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
		fmt.Fprintf(stats.statsWrite, "Statistics of task number %d\n", taskId)
		fmt.Fprintf(stats.statsWrite, "Total runs: %d\n", stats.total[taskId])
		fmt.Fprintf(stats.statsWrite, "Successful runs: %d\n", stats.successful[taskId])
		fmt.Fprintf(stats.statsWrite, "Error runs: %d\n", stats.total[taskId]-stats.successful[taskId])
		fmt.Fprintf(stats.statsWrite, "Percentage of successful runs: %.2f%%\n", float64(stats.successful[taskId]*100)/float64(stats.total[taskId]))
		if stats.results[taskId] == nil {
			continue
		}
		fmt.Fprintf(stats.statsWrite, "Errors while executing:\n")
		for output, res := range stats.results[taskId] {
			fmt.Fprintf(stats.statsWrite, "	This error occurs: %d times\n", res.count)
			for id, pool := range res.pools {
				if pool == 0 {
					continue
				}

				fmt.Fprintf(stats.statsWrite, "		In pool %d: %d times\n", id, pool)
			}
			fmt.Fprintf(stats.statsWrite, "	Error: \n%s\n", output)
		}
	}
	fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
	fmt.Fprintf(stats.statsWrite, "Statistics summary\n")
	fmt.Fprintf(stats.statsWrite, "Total runs: %d\n", total)
	fmt.Fprintf(stats.statsWrite, "Successful runs: %d\n", successful)
	fmt.Fprintf(stats.statsWrite, "Error runs: %d\n", total-successful)
	fmt.Fprintf(stats.statsWrite, "Percentage of successful runs: %.2f%%\n", float64(successful*100)/float64(total))
	if total == successful {
		return
	}
	fmt.Fprintf(stats.statsWrite, "Errors while executing:\n")
	for taskId, result := range stats.results {
		fmt.Fprintf(stats.statsWrite, "	Errors for task number %d\n", taskId)
		for output, res := range result {
			fmt.Fprintf(stats.statsWrite, "		This error occurs: %d times\n", res.count)
			for id, pool := range res.pools {
				if pool == 0 {
					continue
				}

				fmt.Fprintf(stats.statsWrite, "			In pool %d: %d times\n", id, pool)
			}
			fmt.Fprintf(stats.statsWrite, "		Error: \n%s\n", output)
		}
	}
	fmt.Fprintf(stats.statsWrite, "------------------------------------\n")
}
