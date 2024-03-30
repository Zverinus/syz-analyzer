package main

import (
	"encoding/json"
	"github.com/google/syzkaller/pkg/log"
	"net/http"
)

type Monitor struct {
	stats *Statistics
}

func initMonitor(stats *Statistics) *Monitor {
	monitor := &Monitor{stats: stats}
	monitor.initHandling()
	return monitor
}

func (monitor *Monitor) listenAndServe(addr string) error {
	log.Logf(0, "Monitor the results at http://127.0.0.1:8080/")
	return http.ListenAndServe(addr, nil)
}

func (monitor *Monitor) initHandling() {
	http.Handle("/api/stats.json", monitor.getStats())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte("<a href='api/stats.json'>show stats</a>"))
	})
}

type StatisticsJSON struct {
	TotalRuns      int
	SuccessfulRuns int
	ErrorRuns      int
	Results        map[string]*ResultJSON
}

type ResultJSON struct {
	Program        string
	TotalRuns      int
	SuccessfulRuns int
	ErrorRuns      int
	Errors         map[string]*ErrorInfoJSON
}

type ErrorInfoJSON struct {
	Error string
	Pools []int
	Count int
}

func (monitor *Monitor) getStats() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		data := monitor.getData()

		response, err := json.MarshalIndent(
			data,
			"",
			"\t",
		)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write(response)
	})
}

func (monitor *Monitor) getData() interface{} {
	stats := monitor.stats

	stats.mu.Lock()
	defer stats.mu.Unlock()

	data := &StatisticsJSON{
		TotalRuns:      stats.totalRuns,
		SuccessfulRuns: stats.successfulRuns,
		ErrorRuns:      stats.errorRuns,
		Results:        make(map[string]*ResultJSON),
	}

	for programId, result := range stats.results {
		data.Results[programId] = &ResultJSON{
			Program:        result.program,
			TotalRuns:      result.totalRuns,
			SuccessfulRuns: result.successfulRuns,
			ErrorRuns:      result.errorRuns,
			Errors:         make(map[string]*ErrorInfoJSON),
		}
		for errorId, info := range result.errors {
			data.Results[programId].Errors[errorId] = &ErrorInfoJSON{
				Error: info.error,
				Pools: info.pools,
				Count: info.count,
			}
		}
	}

	return data
}
