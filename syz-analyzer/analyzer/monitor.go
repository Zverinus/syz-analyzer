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
	"github.com/google/syzkaller/syz-analyzer/shlogger"
	"github.com/gorilla/websocket"

	_ "github.com/google/syzkaller/syz-analyzer/analyzer/docs"
	httpSwagger "github.com/swaggo/http-swagger" // http-swagger middleware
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
	log.Logf(0, "Swagger docs at http://%s/swagger/index.html", addr)
	http.Handle("/swagger/", httpSwagger.Handler(
		httpSwagger.URL("http://"+addr+"/swagger/doc.json"),
	))
	return http.ListenAndServe(addr, nil)
}

// initHandling registers handles for the monitoring.
func (monitor *Monitor) initHandling() {
	http.Handle("/api/get_task", monitor.GetTask())
	http.Handle("/api/add_task", monitor.AddTask())
	http.Handle("/api/stop_task", monitor.StopTask())
	http.Handle("/api/run_task", monitor.RunTask())
	http.Handle("/api/stop_tasks", monitor.StopTasks())
	http.Handle("/api/run_tasks", monitor.RunTasks())
	http.Handle("/api/is_running", monitor.IsRunning())
	http.Handle("/api/get_pools", monitor.Pools())
	http.Handle("/api/run_pool", monitor.RunPool())
	http.Handle("/api/stop_pool", monitor.StopPool())

	// New api requests
	http.Handle("/api/stats.json", monitor.Stats())
	http.Handle("/api/add_experiment", monitor.CreateExperiment())
	http.Handle("/api/run_experiment", monitor.RunExperiment())
	http.Handle("/api/stop_experiment", monitor.StopExperiment())
	http.Handle("/api/delete_experiment", monitor.DeleteExperiment())
	http.Handle("/api/delete_experiments", monitor.DeleteExperiments())
	http.Handle("/api/get_programs", monitor.GetPrograms())
	http.Handle("/api/add_program", monitor.AddProgram())
	http.Handle("/api/create_pool", monitor.CreatePool())
	http.Handle("/api/terminal", monitor.getTerminal())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte(baseStr))
	})
}

// StopTask godoc
//
//	@Summary		Stop task
//	@Description	Stop task execution and remove it from execution queues
//	@Tags			tasks
//	@Param			id		query		string		true	"Task ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/stop_task	[patch]
func (monitor *Monitor) StopTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		err := analyzer.StopTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write([]byte("ok"))
	})
}

// StopTasks godoc
//
//	@Summary		Stops task
//	@Description	Stops task execution and remove it from execution queues
//	@Tags			tasks
//	@Param			tasks	body		[]string	true	"Task ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/stop_tasks	[patch]
func (monitor *Monitor) StopTasks() http.Handler {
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

		writer.Write([]byte("ok"))
	})
}

// GetTask godoc
//
//	@Summary		Get task
//	@Description	Get task from statistics by id
//	@Tags			tasks
//	@Param			id		query		string		true	"Task ID"
//	@Success		200		{object}	main.ResultJSON
//	@Failure		500		{object}	string
//	@Router			/api/get_task	[get]
func (monitor *Monitor) GetTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		data, err := analyzer.GetTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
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

// RunTask godoc
//
//	@Summary		Run task
//	@Description	Run task from statistics
//	@Tags			tasks
//	@Param			id		query		string		true	"Task ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/run_task	[patch]
func (monitor *Monitor) RunTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		err := analyzer.RunTask(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write([]byte("ok"))
	})
}

// RunTasks godoc
//
//	@Summary		Run tasks
//	@Description	Run tasks from statistics
//	@Tags			tasks
//	@Param			tasks	body		[]string	true	"Task's IDs"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/run_tasks	[patch]
func (monitor *Monitor) RunTasks() http.Handler {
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

		writer.Write([]byte("ok"))
	})
}

// AddTask godoc
//
//	@Summary		Add task
//	@Description	Add a new task to all virtual machines
//	@Tags			tasks
//	@Param			reproducer	formData	file	true	"Reproducer file"
//	@Param			name		formData	string	true	"Task name"
//	@Param			repeat		formData	integer	true	"Determines how many times the task should be executed"
//	@Success		200		{object}	integer
//	@Failure		500		{object}	string
//	@Router			/api/add_task	[post]
func (monitor *Monitor) AddTask() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		request.ParseMultipartForm(10 << 20)

		file, _, err := request.FormFile("reproducer")

		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		defer file.Close()

		name := request.FormValue("name")
		repeat, err := strconv.Atoi(request.FormValue("repeat"))

		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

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

// IsRunning godoc
//
//	@Summary		Is task running
//	@Description	Check whether the task is running on virtual machines
//	@Tags			tasks
//	@Param			id		query		string		true	"Task ID"
//	@Success		200		{object}	boolean
//	@Router			/api/is_running		[get]
func (monitor *Monitor) IsRunning() http.Handler {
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

// Pools godoc
//
//	@Summary		Pools information
//	@Description	get current pools information
//	@Tags			pools
//	@Produce		json
//	@Success		200		{object}	main.ManagerJSON
//	@Failure		500		{object}	string
//	@Router			/api/get_pools		[get]
func (monitor *Monitor) Pools() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		writer.Header().Set("Content-Type", "application/json")
		data := monitor.analyzer.Pools()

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

// RunPool godoc
//
//	@Summary		Run pool
//	@Description	Run existing pool
//	@Tags			pools
//	@Param			id		query		integer		true	"Pool ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/run_pool		[patch]
func (monitor *Monitor) RunPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		poolID, err := strconv.Atoi(request.FormValue("id"))
		if err != nil {
			http.Error(writer, "Wrong id format. Number should be provided.", 500)
			return
		}

		monitor.analyzer.RunPool(poolID)

		writer.Write([]byte("ok"))
	})
}

// StopPool godoc
//
//	@Summary		Stop pool
//	@Description	Stop existing pool
//	@Tags			pools
//	@Param			id		query		integer		true	"Pool ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/stop_pool		[patch]
func (monitor *Monitor) StopPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		poolID, err := strconv.Atoi(request.FormValue("id"))
		if err != nil {
			http.Error(writer, "Wrong id format. Number should be provided.", 500)
			return
		}

		monitor.analyzer.StopPool(poolID)

		writer.Write([]byte("ok"))
	})
}

// New api requests

// Stats godoc
//
//	@Summary		Experiments statistics
//	@Description	Get experiments execution statistics
//	@Tags			statistics
//	@Produce		json
//	@Success		200		{object}	main.StatisticsJSON
//	@Failure		500		{object}	string
//	@Router			/api/stats.json		[get]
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

// CreateExperiment godoc
//
//	@Summary		Create experiment
//	@Description 	Create a new experiment
//	@Tags			experiments
//	@Success		200		{object}	string
//	@Failure		422		{object}	string
//	@Router			/api/add_experiment	[post]
func (monitor *Monitor) CreateExperiment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		name := r.FormValue("name")

		repeat, err := strconv.Atoi(r.FormValue("repeat"))
		if err != nil {
			http.Error(w, "repeat: "+err.Error(), 422)
			return
		}

		algorithmFlag, err := strconv.Atoi(r.FormValue("algorithmFlag"))
		if err != nil {
			http.Error(w, "algorithmFlag: "+err.Error(), 422)
			return
		}

		var programs []string
		err = json.Unmarshal([]byte(r.FormValue("programs")), &programs)
		if err != nil {
			http.Error(w, "programs: "+err.Error(), 422)
			return
		}

		var repeats []int
		err = json.Unmarshal([]byte(r.FormValue("repeats")), &repeats)
		if err != nil {
			http.Error(w, "repeats: "+err.Error(), 422)
			return
		}

		var pools []int
		err = json.Unmarshal([]byte(r.FormValue("pools")), &pools)
		if err != nil {
			http.Error(w, "pools: "+err.Error(), 422)
			return
		}

		monitor.analyzer.CreateExperiment(name, programs, repeats, pools, repeat, algorithmFlag)
		monitor.analyzer.RunExperiment(name)
		w.Write([]byte("ok"))
	})
}

// RunExperiment godoc
//
//	@Summary		Run experiment
//	@Description	Run again stopped experiment
//	@Tags			experiments
//	@Param			id		query		string		true	"Experiment ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/run_experiment	[patch]
func (monitor *Monitor) RunExperiment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)

		id := r.FormValue("id")

		err := monitor.analyzer.RunExperiment(id)
		if err != nil {
			http.Error(w, err.Error(), 500)
		}
		w.Write([]byte("ok"))
	})
}

// StopExperiment godoc
//
//	@Summary 		Stop experiment
//	@Description	Stop running experiment
//	@Tags			experiments
//	@Param			id		query			string		true		"Experiment ID"
//	@Success		200		{object}		string
//	@Failure		500		{object}		string
//	@Router			/api/stop_experiment	[patch]
func (monitor *Monitor) StopExperiment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)

		id := r.FormValue("id")

		err := monitor.analyzer.StopExperiment(id)
		if err != nil {
			http.Error(w, err.Error(), 500)
		}
		w.Write([]byte("ok"))
	})
}

// DeleteExperiment godoc
//
//	@Summary		Delete experiment
//	@Description	Delete experiment from statistics and execution queues
//	@Tags			experiments
//	@Param			id		query		string		true	"Experiment ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/delete_experimnent	[delete]
func (monitor *Monitor) DeleteExperiment() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		id := request.FormValue("id")
		analyzer := monitor.analyzer

		err := analyzer.DeleteExperiment(id)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write([]byte("ok"))
	})
}

// DeleteExperiments godoc
//
//	@Summary		Delete experiments
//	@Description	Delete experiments from statistics and execution queues
//	@Tags			experiments
//	@Param			experiments	body	[]string	true	"Experiment IDs"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/delete_experiments	[delete]
func (monitor *Monitor) DeleteExperiments() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)
		var experiments []string
		err := json.NewDecoder(request.Body).Decode(&experiments)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		analyzer := monitor.analyzer
		for _, id := range experiments {
			analyzer.DeleteExperiment(id)
		}

		writer.Write([]byte("ok"))
	})
}

// TODO: Check get programs success return type

// GetPrograms godoc
//
//	@Summary		Get programs
//	@Description	Get all added programs
//	@Tags			programs
//	@Failure		500		{object}	string
//	@Router			/api/get_programs	[get]
func (monitor *Monitor) GetPrograms() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		w.Header().Set("Content-Type", "application/json")
		data := monitor.analyzer.GetPrograms()

		response, err := json.MarshalIndent(
			data,
			"",
			"\t",
		)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		w.Write(response)
	})
}

// AddProgram godoc
//
//	@Summary		Add program
//	@Description	Add a new program
//	@Tags			programs
//	@Param			reproducer	formData	file	true	"Reproducer file"
//	@Param			name		formData	string	true	"Task name"
//	@Success		200			{object}	integer
//	@Failure		500			{object}	string
//	@Router			/api/add_program		[post]
func (monitor *Monitor) AddProgram() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		r.ParseMultipartForm(10 << 20)

		file, _, err := r.FormFile("reproducer")

		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		defer file.Close()

		name := r.FormValue("name")

		buf := bytes.NewBuffer(nil)
		if _, err := io.Copy(buf, file); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		analyzer := monitor.analyzer

		entries := analyzer.target.ParseLog(buf.Bytes())
		programs := make([]*prog.Prog, 0)

		for _, entry := range entries {
			programs = append(programs, entry.P)
		}

		analyzer.AddPrograms(programs, name)
		w.Write([]byte(strconv.Itoa(len(programs))))
	})
}

// CreatePool godoc
//
//	@Summary		Create pool
//	@Description	Create a new pool
//	@Tags			pools
//	@Param			name				query		string	true	"Pool's name"
//	@Param			link				query		string	true	"Kernel repository link"
//	@Param			commit				query		string	true	"Commit hashcode"
//	@Param			procs				query		integer	true	"Number of proccesses"
//	@Param			count				query		integer	true	"Number of virtual machines"
//	@Param			cpu					query		integer	true	"Number of cpus per machine"
//	@Param			memory				query		integer	true	"Size of memory per machine"
//	@Param			kernelConfig		formData	file	true	"Kernel config file"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/stop_pool		[post]
func (monitor *Monitor) CreatePool() http.Handler {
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
			return
		}

		writer.Write([]byte("ok"))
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
		go shlogger.Add(&ch)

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
