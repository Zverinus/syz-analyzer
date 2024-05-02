package main

import (
	"bytes"
	"encoding/json"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	"io"
	"net/http"
)

// Monitor provides json data of the syz-analyze results.
type Monitor struct {
	analyzer *Analyzer
	stats    *Statistics
}

// initMonitor creates the Monitor instance with Statistics.
func initMonitor(analyzer *Analyzer) *Monitor {
	monitor := &Monitor{
		stats:    analyzer.statistics,
		analyzer: analyzer,
	}
	monitor.initHandling()
	return monitor
}

// listenAndServe starts the server.
func (monitor *Monitor) listenAndServe(addr string) error {
	log.Logf(0, "Monitor the results at http://%s", addr)
	return http.ListenAndServe(addr, nil)
}

// initHandling registers handles for the monitoring.
func (monitor *Monitor) initHandling() {
	http.Handle("/api/stats.json", monitor.getStats())
	http.Handle("/api/add_task", monitor.addTask())
	http.Handle("/api/stop_task", monitor.stopTask())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte("<body> <a href='api/stats.json'>show stats</a> <form action=\"/api/add_task\" method=\"post\" enctype=\"multipart/form-data\">\n\t<p><input type=\"file\" name=\"reproducer\">\n\t<p><button type=\"submit\">Submit reproducer</button>\n\t</form>  </body>"))
	})
}

// StatisticsJSON provides information for the "/api/stats.json" render.
type StatisticsJSON struct {
	TotalRuns      int
	SuccessfulRuns int
	ErrorRuns      int
	Results        map[string]*ResultJSON
}

// ResultJSON provides information for the "/api/stats.json" render.
type ResultJSON struct {
	Program        string
	TotalRuns      int
	SuccessfulRuns int
	ErrorRuns      int
	Errors         map[string]*ErrorInfoJSON
}

// ErrorInfoJSON provides information for the "/api/stats.json" render.
type ErrorInfoJSON struct {
	Error string
	Pools []int
	Count int
}

func (monitor *Monitor) stopTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		err := analyzer.stopTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
		}
	})
}

func (monitor *Monitor) addTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		request.ParseMultipartForm(10 << 20)

		file, _, err := request.FormFile("reproducer")

		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		defer file.Close()

		buf := bytes.NewBuffer(nil)
		if _, err := io.Copy(buf, file); err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}
		analyzer := monitor.analyzer

		entries := analyzer.target.ParseLog(buf.Bytes())
		programs := make([]*prog.Prog, 0)

		for _, entry := range entries {
			programs = append(programs, entry.P)
		}

		analyzer.addTasks(programs, INFINITY_FLAG)
	})
}

// getStats provides general response for statistics.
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

// getData converts current statistics to the StatisticsJSON object.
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
