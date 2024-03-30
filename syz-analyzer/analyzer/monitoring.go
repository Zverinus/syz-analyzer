package main

import (
	"encoding/json"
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
	return http.ListenAndServe(addr, nil)
}

func (monitor *Monitor) initHandling() {
	http.Handle("/api/stats.json", monitor.getStats())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte("<a href='api/stats.json'>show stats</a>"))
	})
}

type StatsJSON struct {
	Total      map[int64]int
	Successful map[int64]int
	Results    map[int64]map[string]*ExecResultJSON
	Programs   []string
	Pools      int
}

type ExecResultJSON struct {
	Pools []int
	Count int
}

func (monitor *Monitor) getStats() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")

		stats := monitor.stats

		data := &StatsJSON{
			Total:      stats.total,
			Successful: stats.successful,
			Results:    make(map[int64]map[string]*ExecResultJSON),
			Programs:   stats.programs,
			Pools:      stats.pools,
		}

		for id, result := range stats.results {
			data.Results[id] = make(map[string]*ExecResultJSON)
			for output, execResult := range result {
				data.Results[id][output] = &ExecResultJSON{
					Pools: execResult.pools,
					Count: execResult.count,
				}
			}
		}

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
