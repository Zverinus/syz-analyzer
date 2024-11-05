package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	"github.com/gorilla/websocket"
)

// Monitor provides json data of the syz-analyze results.
type Monitor struct {
	analyzer *Analyzer
	stats    *Statistics
}

// NewMonitor creates the Monitor instance with Statistics.
func NewMonitor(analyzer *Analyzer) *Monitor {
	monitor := &Monitor{
		stats:    analyzer.statistics,
		analyzer: analyzer,
	}
	monitor.initHandling()
	return monitor
}

// enableCors allows another computers to communicate with the server.
func enableCors(writer *http.ResponseWriter) {
	(*writer).Header().Set("Access-Control-Allow-Origin", "*")
}

// listenAndServe starts the server.
func (monitor *Monitor) listenAndServe(addr string) error {
	log.Logf(0, "Monitor the results at http://%s", addr)
	return http.ListenAndServe(addr, nil)
}

// initHandling registers handles for the monitoring.
func (monitor *Monitor) initHandling() {
	http.Handle("/api/stats.json", monitor.Stats())
	http.Handle("/api/add_task", monitor.addTask())
	http.Handle("/api/stop_task", monitor.stopTask())
	http.Handle("/api/run_task", monitor.runTask())
	http.Handle("/api/stop_tasks", monitor.stopTasks())
	http.Handle("/api/run_tasks", monitor.runTasks())
	http.Handle("/api/delete_task", monitor.deleteTask())
	http.Handle("/api/delete_tasks", monitor.deleteTasks())
	http.Handle("/api/is_running", monitor.isRunning())
	http.Handle("/api/get_pools", monitor.getPools())
	http.Handle("/api/run_pool", monitor.runPool())
	http.Handle("/api/stop_pool", monitor.stopPool())
	http.Handle("/api/create_pool", monitor.createPool())
	http.Handle("/api/terminal", monitor.getTerminal())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte(baseStr))
	})
}

func (monitor *Monitor) deleteTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		analyzer.DeleteTask(id)
	})
}

func (monitor *Monitor) stopTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		err := analyzer.StopTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
		}
	})
}

func (monitor *Monitor) runTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer
		err := analyzer.RunTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
		}
	})
}

func (monitor *Monitor) stopTasks() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		var tasks []string
		err := json.NewDecoder(request.Body).Decode(&tasks)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		log.Logf(0, "tasks: %+v", tasks)
		analyzer := monitor.analyzer
		for _, id := range tasks {
			analyzer.StopTask(id)
		}
	})
}

func (monitor *Monitor) deleteTasks() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		var tasks []string
		err := json.NewDecoder(request.Body).Decode(&tasks)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		log.Logf(0, "tasks: %+v", tasks)
		analyzer := monitor.analyzer
		for _, id := range tasks {
			analyzer.DeleteTask(id)
		}
	})
}

func (monitor *Monitor) runTasks() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		var tasks []string
		err := json.NewDecoder(request.Body).Decode(&tasks)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		log.Logf(0, "tasks: %+v", tasks)
		analyzer := monitor.analyzer
		for _, id := range tasks {
			analyzer.RunTask(id)
		}
	})
}

func (monitor *Monitor) addTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		request.ParseMultipartForm(10 << 20)

		file, _, err := request.FormFile("reproducer")
		name := request.FormValue("name")
		repeat, _ := strconv.Atoi(request.FormValue("repeat"))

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

		analyzer.AddTasks(programs, name, repeat)
		writer.Write([]byte(strconv.Itoa(len(programs))))
	})
}

func (monitor *Monitor) isRunning() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		taskID := request.FormValue("id")
		isRunning := monitor.analyzer.IsRunning(taskID)
		_, err := fmt.Fprintf(writer, "%t", isRunning)
		if err != nil {
			log.Errorf("%v", err)
		}
	})
}

func (monitor *Monitor) getPools() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		writer.Header().Set("Content-Type", "application/json")
		data := monitor.analyzer.GetPools()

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

func (monitor *Monitor) runPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		poolID, err := strconv.Atoi(request.FormValue("id"))
		if err != nil {
			http.Error(writer, "wrond id format. It should be number.", 500)
			return
		}

		go monitor.analyzer.RunPool(poolID)
	})
}

func (monitor *Monitor) stopPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		poolID, err := strconv.Atoi(request.FormValue("id"))
		if err != nil {
			http.Error(writer, "wrond id format. It should be number.", 500)
			return
		}

		go monitor.analyzer.StopPool(poolID)
	})
}

// Stats godoc
//
//	@Summary		Tasks statistics
//	@Description	get tasks execution statistics
//	@Tags			statistics
//	@Produce		json
//	@Success		200		{object}	main.StatisticsJSON
//	@Failure		500		{object}	string
//	@Router			/api/get_pools	[get]
func (monitor *Monitor) Stats() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		enableCors(&writer)
		writer.Header().Set("Content-Type", "application/json")
		data := monitor.stats.JSON()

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

func (monitor *Monitor) createPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)

		request.ParseMultipartForm(10 << 20)

		log.Logf(0, "%v", request)
		name := request.FormValue("name")
		link := request.FormValue("link")
		commit := request.FormValue("commit")
		procs, _ := strconv.Atoi(request.FormValue("procs"))
		count, _ := strconv.Atoi(request.FormValue("count"))
		cpu, _ := strconv.Atoi(request.FormValue("cpu"))
		memory, _ := strconv.Atoi(request.FormValue("memory"))
		log.Logf(0, "\n%s %s %s %d %d %d %d\n", name, link, commit, procs, count, cpu, memory)
		kernelConfig, _, err := request.FormFile("kernelConfig")
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}
		defer kernelConfig.Close()

		kernelConfigBuf := bytes.NewBuffer(nil)
		if _, err := io.Copy(kernelConfigBuf, kernelConfig); err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		newPoolInfo := &AddPoolInfo{
			name:         name,
			link:         link,
			commit:       commit,
			procs:        procs,
			count:        count,
			cpu:          cpu,
			memory:       memory,
			kernelConfig: kernelConfigBuf.String(),
		}

		err = monitor.analyzer.CreatePool(newPoolInfo)
		if err != nil {
			http.Error(writer, err.Error(), 500)
		}
	})
}

func (monitor *Monitor) getTerminal() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)

		upgrader := websocket.Upgrader{
			WriteBufferSize: 1024,
			ReadBufferSize:  1024,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		}

		ws, err := upgrader.Upgrade(writer, request, nil)
		if err != nil {
			log.Fatal(err)
		}
		defer ws.Close()

		ch := make(chan string)
		monitor.analyzer.manager.sharedLogger.addListener(&ch)

		for {
			msg := <-ch
			ws.WriteMessage(websocket.TextMessage, []byte(msg))
		}
	})
}

const baseStr = `
<html>
<body> 
<a href="/api/stats.json">show stats</a> 
<form action="/api/add_task" method="post" enctype="multipart/form-data">
	<p><input type="file" name="reproducer">
	<p><button type="submit">Submit task</button>
</form> 
<div> to stop task type: /api/stop_task?id={task_id}</div>
<div> to run task type: /api/run_task?id={task_id}</div> 
<div> to stop pool type: /api/stop_pool?id={pool_id}</div>
<div> to run pool type: /api/run_pool?id={pool_id}</div> 
</body>
</html>
`
