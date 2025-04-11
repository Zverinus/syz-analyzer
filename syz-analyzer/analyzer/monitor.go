package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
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
	http.Handle("/api/get_pools", monitor.Pools())
	http.Handle("/api/create_pool", monitor.CreatePool())
	http.Handle("/api/run_pool", monitor.RunPool())
	http.Handle("/api/stop_pool", monitor.StopPool())
	http.Handle("/api/copy_pool", monitor.CopyPool())
	http.Handle("/api/delete_pool", monitor.DeletePool())
	http.Handle("/api/stats.json", monitor.Stats())
	http.Handle("/api/get_experiment", monitor.ExperimentStats())
	http.Handle("/api/add_experiment", monitor.CreateExperiment())
	http.Handle("/api/add_bisect_experiment", monitor.CreateBisectExperiment())
	http.Handle("/api/get_bisect_experiment", monitor.BisectExperimentStats())
	http.Handle("/api/get_bisect_experiments", monitor.BisectStats())
	http.Handle("/api/run_experiment", monitor.RunExperiment())
	http.Handle("/api/stop_experiment", monitor.StopExperiment())
	http.Handle("/api/delete_experiment", monitor.DeleteExperiment())
	http.Handle("/api/delete_experiments", monitor.DeleteExperiments())
	http.Handle("/api/get_programs", monitor.GetPrograms())
	http.Handle("/api/add_program", monitor.AddProgram())
	http.Handle("/api/delete_program", monitor.DeleteProgram())
	http.Handle("/api/delete_programs", monitor.DeletePrograms())
	http.Handle("/api/terminal", monitor.getTerminal())

	http.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte(baseStr))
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
//	@Success		200		{object}	map[string]main.BasicExperimentJSON
//	@Failure		500		{object}	string
//	@Router			/api/stats.json		[get]
func (monitor *Monitor) Stats() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		enableCors(&writer)
		writer.Header().Set("Content-Type", "application/json")
		data := monitor.analyzer.Stats(EXP_BASIC)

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

// ExperimentStats godoc
//
// @Summary		Experiment statistics
// @Description	Get a certain experiment execution statistics by it's id
// @Tags			statistics
// @Produce		json
// @Param			id		query		string		true	"Experiment ID"
// @Success		200		{object}	main.BisectExperimentJSON
// @Failure		500		{object}	string
// @Router		/api/get_experiment	[get]
func (monitor *Monitor) ExperimentStats() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		id := r.FormValue("id")

		w.Header().Set("Content-Type", "application/json")

		data, err := monitor.analyzer.GetExperiment(id)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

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

// CreateExperiment godoc
//
//	@Summary		Create experiment
//	@Description 	Create a new experiment
//	@Tags			experiments
//	@Param			name			formData	string		true	"Experiment ID"
//	@Param			repeat			formData	int			true	"How many times to repeat the Experiment execution"
//	@Param			algorithmFlag	formData	int			true	"Determines what algorithms should be used"
//	@Param			programs		formData	[]string	true	"Program IDs"
//	@Param			targetErrors	formData	[]string	true	"Target errors"
//	@Param			repeats			formData	[]int		true	"How many times each program should be run"
//	@Param			pools			formData	[]int		true	"What pools should be used"
//	@Success		200				{object}	string
//	@Failure		422				{object}	string
//	@Router			/api/add_experiment	[post]
func (monitor *Monitor) CreateExperiment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		name := r.FormValue("name")

		repeat, err := strconv.Atoi(r.FormValue("repeat"))
		if err != nil {
			http.Error(w, "repeat: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		algorithmFlag, err := strconv.Atoi(r.FormValue("algorithmFlag"))
		if err != nil {
			http.Error(w, "algorithmFlag: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var programs []string
		err = json.Unmarshal([]byte(r.FormValue("programs")), &programs)
		if err != nil {
			http.Error(w, "programs: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var repeats []int
		err = json.Unmarshal([]byte(r.FormValue("repeats")), &repeats)
		if err != nil {
			http.Error(w, "repeats: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var pools []int
		err = json.Unmarshal([]byte(r.FormValue("pools")), &pools)
		if err != nil {
			http.Error(w, "pools: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var targetErrors []string
		err = json.Unmarshal([]byte(r.FormValue("targetErrors")), &targetErrors)
		if err != nil {
			http.Error(w, "target errors: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		err = monitor.analyzer.CreateExperiment(name, programs, repeats, pools, targetErrors, repeat, algorithmFlag)
		if err != nil {
			http.Error(w, "create experiment: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		err = monitor.analyzer.RunExperiment(name)
		if err != nil {
			http.Error(w, "run experiment: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Write([]byte("ok"))
	})
}

// CreateBisectExperiment godoc
//
//	@Summary		Create bisect experiment
//	@Description 	Create a new bisect experiment
//	@Tags			experiments
//	@Param			name			query		string		true	"Experiment ID"
//	@Param			errorMessage	query		string		true	"Error message that we search"
//	@Param			repeat			query		int			true	"How many times to repeat the Experiment execution each step"
//	@Param			programs		body		[]string	true	"Program IDs"
//	@Param			repeats			body		[]int		true	"How many times each program should be run"
//	@Param			link				query		string	true	"Kernel repository link"
//	@Param			goodCommit			query		string	true	"Good commit hashcode"
//	@Param			badCommit			query		string	true	"Bad commit hashcode"
//	@Param			procs				query		integer	true	"Number of proccesses"
//	@Param			count				query		integer	true	"Number of virtual machines"
//	@Param			cpu					query		integer	true	"Number of cpus per machine"
//	@Param			memory				query		integer	true	"Size of memory per machine"
//	@Param			kernelConfig		formData	file	false	"Kernel config file"
//	@Success		200				{object}	string
//	@Failure		422				{object}	string
//	@Router			/api/add_bisect_experiment	[post]
func (monitor *Monitor) CreateBisectExperiment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		name := r.FormValue("name")
		errorMessage := r.FormValue("errorMessage")
		link := r.FormValue("link")
		goodCommit := r.FormValue("goodCommit")
		badCommit := r.FormValue("badCommit")

		procs, err := strconv.Atoi(r.FormValue("procs"))
		if err != nil {
			http.Error(w, "procs: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		count, err := strconv.Atoi(r.FormValue("count"))
		if err != nil {
			http.Error(w, "count: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		cpu, err := strconv.Atoi(r.FormValue("cpu"))
		if err != nil {
			http.Error(w, "cpu: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		memory, err := strconv.Atoi(r.FormValue("memory"))
		if err != nil {
			http.Error(w, "memory: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		repeat, err := strconv.Atoi(r.FormValue("repeat"))
		if err != nil {
			http.Error(w, "repeat: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var programs []string
		err = json.Unmarshal([]byte(r.FormValue("programs")), &programs)
		if err != nil {
			http.Error(w, "programs: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		var repeats []int
		err = json.Unmarshal([]byte(r.FormValue("repeats")), &repeats)
		if err != nil {
			http.Error(w, "repeats: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		kernelConfig, _, err := r.FormFile("kernelConfig")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer kernelConfig.Close()

		kernelConfigBuf := bytes.NewBuffer(nil)
		if _, err = io.Copy(kernelConfigBuf, kernelConfig); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		err = monitor.analyzer.CreateBisectExperiment(name, programs, repeats, repeat, errorMessage, link, goodCommit, badCommit, kernelConfigBuf.String(), procs, count, cpu, memory)
		if err != nil {
			http.Error(w, "create experiment: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		err = monitor.analyzer.RunExperiment(name)
		if err != nil {
			http.Error(w, "run experiment: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Write([]byte("ok"))
	})
}

// BisectExperimentStats godoc
//
//	@Summary		Bisect experiment stats
//	@Description	Get bisect experiment data
//	@Tags 			experiments
//	@Param			id		query		string	true	"Experiment ID"
//	@Success		200		{object}	main.BisectExperimentJSON
//	@Failure		422		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/get_bisect_experiment	[get]
func (monitor *Monitor) BisectExperimentStats() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)

		id := r.FormValue("id")
		if id == "" {
			http.Error(w, "id can't be empty", http.StatusUnprocessableEntity)
			return
		}

		result, err := monitor.analyzer.GetBisectExperiment(id)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		// result := &BisectExperimentJSON{
		// 	Name:        "test",
		// 	Category:    EXP_BISECT,
		// 	Status:      "a7c40a6818c34f1ea1 is the first bad commit \n commit a7c40a6818c34f1ea1 \n Merge: xxx xxx \n Author: Remi Mercier \n Date:   Tue Aug 3 13:51:20 2021 +0000",
		// 	IsRunning:   false,
		// 	TargetError: "mesyac sna",
		// 	Results: []*BisectResultJSON{
		// 		{
		// 			Commit:  "02ca345f3e29217bb6553",
		// 			Status:  "bad",
		// 			Message: "Bisecting: 4 revisions left to test after this (roughly 4 steps) \n [02ca345f3e29217bb6553] Refactor the asset pipeline",
		// 		},
		// 		{
		// 			Commit:  "76c502e15dba8ac5b",
		// 			Status:  "bad",
		// 			Message: "Bisecting: 11 revisions left to test after this (roughly 3 steps) \n [76c502e15dba8ac5b] Add new feature",
		// 		},
		// 		{
		// 			Commit:  "e7e6f2ab20a7f9b",
		// 			Status:  "bad",
		// 			Message: "Bisecting: 3 revisions left to test after this (roughly 2 steps) \n [e7e6f2ab20a7f9b] Merge branch 'new-payment-system' into 'main'",
		// 		},
		// 		{
		// 			Commit:  "4a6d8943db4e2d",
		// 			Status:  "bad",
		// 			Message: "Bisecting: 1 revision left to test after this (roughly 1 step) \n [4a6d8943db4e2d] Change CORS",
		// 		},
		// 		{
		// 			Commit:  "996e5a376c7b9",
		// 			Status:  "good",
		// 			Message: "Bisecting: 0 revisions left to test after this (roughly 1 step) \n [996e5a376c7b9] Update GEMFILE",
		// 		},
		// 		{
		// 			Commit:  "a7c40a6818c34f1ea1",
		// 			Status:  "bad",
		// 			Message: "a7c40a6818c34f1ea1 is the first bad commit \n commit a7c40a6818c34f1ea1 \n Merge: xxx xxx \n Author: Remi Mercier \n Date:   Tue Aug 3 13:51:20 2021 +0000",
		// 		},
		// 	},
		// 	Programs: []*ProgramRepeatJSON{
		// 		{
		// 			Program: &ProgramJSON{
		// 				Prog: "syz_usbip_server_init(0x1)",
		// 			},
		// 			Repeat: 100,
		// 		},
		// 	},
		// 	Link:         "https://github.com/torvalds/linux.git",
		// 	GoodCommit:   "a382b06d297e78ed7ac67afd0d8e8690406ac4ca",
		// 	BadCommit:    "80e54e84911a923c40d7bee33a34c1b4be148d7a",
		// 	KernelConfig: "",
		// 	Procs:        4,
		// 	Count:        2,
		// }

		data, err := json.Marshal(result)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		w.Write(data)
	})
}

// BisectStats godoc
//
//	@Summary		Bisect experiments stats
//	@Description	Get all bisect experiments data
//	@Tags 			experiments
//	@Success		200		{object}	map[string]main.BisectExperimentJSON
//	@Failure		422		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/get_bisect_experiments	[get]
func (monitor *Monitor) BisectStats() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)

		results := monitor.analyzer.Stats(EXP_BISECT)

		// results := make(map[string]*BisectExperimentJSON, 0)
		// for i := range 15 {
		// 	result := &BisectExperimentJSON{
		// 		Name:        "test" + strconv.Itoa(i),
		// 		Category:    EXP_BISECT,
		// 		Status:      "a7c40a6818c34f1ea1 is the first bad commit \n commit a7c40a6818c34f1ea1 \n Merge: xxx xxx \n Author: Remi Mercier \n Date:   Tue Aug 3 13:51:20 2021 +0000",
		// 		IsRunning:   false,
		// 		TargetError: "mesyac sna",
		// 		Results: []*BisectResultJSON{
		// 			{
		// 				Commit:  "02ca345f3e29217bb6553",
		// 				Status:  "bad",
		// 				Message: "Bisecting: 4 revisions left to test after this (roughly 4 steps) \n [02ca345f3e29217bb6553] Refactor the asset pipeline",
		// 			},
		// 			{
		// 				Commit:  "76c502e15dba8ac5b",
		// 				Status:  "bad",
		// 				Message: "Bisecting: 11 revisions left to test after this (roughly 3 steps) \n [76c502e15dba8ac5b] Add new feature",
		// 			},
		// 			{
		// 				Commit:  "e7e6f2ab20a7f9b",
		// 				Status:  "bad",
		// 				Message: "Bisecting: 3 revisions left to test after this (roughly 2 steps) \n [e7e6f2ab20a7f9b] Merge branch 'new-payment-system' into 'main'",
		// 			},
		// 			{
		// 				Commit:  "4a6d8943db4e2d",
		// 				Status:  "bad",
		// 				Message: "Bisecting: 1 revision left to test after this (roughly 1 step) \n [4a6d8943db4e2d] Change CORS",
		// 			},
		// 			{
		// 				Commit:  "996e5a376c7b9",
		// 				Status:  "good",
		// 				Message: "Bisecting: 0 revisions left to test after this (roughly 1 step) \n [996e5a376c7b9] Update GEMFILE",
		// 			},
		// 			{
		// 				Commit:  "a7c40a6818c34f1ea1",
		// 				Status:  "bad",
		// 				Message: "a7c40a6818c34f1ea1 is the first bad commit \n commit a7c40a6818c34f1ea1 \n Merge: xxx xxx \n Author: Remi Mercier \n Date:   Tue Aug 3 13:51:20 2021 +0000",
		// 			},
		// 		},
		// 		Programs: []*ProgramRepeatJSON{
		// 			{
		// 				Program: &ProgramJSON{
		// 					Prog: "syz_usbip_server_init(0x1)",
		// 				},
		// 				Repeat: 100,
		// 			},
		// 		},
		// 		Link:         "https://github.com/torvalds/linux.git",
		// 		GoodCommit:   "a382b06d297e78ed7ac67afd0d8e8690406ac4ca",
		// 		BadCommit:    "80e54e84911a923c40d7bee33a34c1b4be148d7a",
		// 		KernelConfig: "",
		// 		Procs:        4,
		// 		Count:        2,
		// 	}
		// 	results[result.Name] = result
		// }

		data, err := json.Marshal(results)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		w.Write(data)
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
//	@Router			/api/delete_experiment	[delete]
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
//	@Param			experiments	body		[]string	true	"Experiment IDs"
//	@Success		200		{object}		string
//	@Failure		500		{object}		string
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
//	@Param			name		formData	string	true	"Program name"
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

// DeleteProgram godoc
//
//	@Summary		Delete program
//	@Description	Delete program from program's list
//	@Tags			programs
//	@Param			id			query		string	true	"Program ID"
//	@Success		200			{object}	string
//	@Failure		422			{object}	string
//	@Router			/api/delete_program		[delete]
func (monitor *Monitor) DeleteProgram() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		id := r.FormValue("id")
		err := monitor.analyzer.DeleteProgram(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}

		w.Write([]byte("ok"))
	})
}

// DeletePrograms godoc
//
//	@Summary		Delete programs
//	@Description	Delete programs from program's list
//	@Tags			programs
//	@Param			programs	body		[]string	true	"Program ID"
//	@Success		200			{object}	string
//	@Failure		422			{object}	string
//	@Router			/api/delete_programs	[delete]
func (monitor *Monitor) DeletePrograms() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		var progs []string
		err := json.NewDecoder(r.Body).Decode(&progs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		for _, id := range progs {
			err := monitor.analyzer.DeleteProgram(id)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnprocessableEntity)
				return
			}
		}

		w.Write([]byte("ok"))
	})
}

// CreatePool godoc
//
//	@Summary		Create pool
//	@Description	Create a new pool
//	@Tags			pools
//	@Param			name				query		string	true	"Pool's name"
//	@Param			link				query		string	false	"Kernel repository link"
//	@Param			commit				query		string	false	"Commit hashcode"
//	@Param			procs				query		integer	true	"Number of proccesses"
//	@Param			count				query		integer	true	"Number of virtual machines"
//	@Param			cpu					query		integer	true	"Number of cpus per machine"
//	@Param			memory				query		integer	true	"Size of memory per machine"
//	@Param			kernelConfig		formData	file	false	"Kernel config file"
//	@Param			bzImage				formData	file	false	"bzImage file"
//	@Param			vmlinux				formData	file	false	"vmlinux file"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/create_pool	[post]
func (monitor *Monitor) CreatePool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		enableCors(&writer)

		request.ParseMultipartForm(10 << 20)
		var err error
		log.Logf(0, "%v", request)
		name := request.FormValue("name")
		link := request.FormValue("link")
		commit := request.FormValue("commit")
		procs, _ := strconv.Atoi(request.FormValue("procs"))
		count, _ := strconv.Atoi(request.FormValue("count"))
		cpu, _ := strconv.Atoi(request.FormValue("cpu"))
		memory, _ := strconv.Atoi(request.FormValue("memory"))

		var kernelConfigBuf *bytes.Buffer

		if link != "" && commit != "" {
			kernelConfig, _, err := request.FormFile("kernelConfig")
			if err != nil {
				http.Error(writer, err.Error(), 500)
				return
			}
			defer kernelConfig.Close()

			kernelConfigBuf = bytes.NewBuffer(nil)
			if _, err = io.Copy(kernelConfigBuf, kernelConfig); err != nil {
				http.Error(writer, err.Error(), 500)
				return
			}
		}

		var bzImage multipart.File
		var vmlinux multipart.File
		if link == "" && commit == "" {

			bzImage, _, err = request.FormFile("bzImage")
			if err != nil {
				http.Error(writer, err.Error(), 500)
				return
			}

			vmlinux, _, err = request.FormFile("vmlinux")
			if err != nil {
				http.Error(writer, err.Error(), 500)
				return
			}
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
			bzImage:      &bzImage,
			vmlinux:      &vmlinux,
		}

		err = monitor.analyzer.CreatePool(newPoolInfo)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write([]byte("ok"))
	})
}

// CopyPool godoc
//
//	@Summary		Copy existing pool
//	@Description	Copy existing pool with new config
//	@Tags			pools
//	@Param			name				query		string	true	"Pool's name"
//	@Param			id					query		integer	true	"Existing pool ID"
//	@Param			procs				query		integer	true	"Number of proccesses"
//	@Param			count				query		integer	true	"Number of virtual machines"
//	@Param			cpu					query		integer	true	"Number of cpus per machine"
//	@Param			memory				query		integer	true	"Size of memory per machine"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/copy_pool	[post]
func (monitor *Monitor) CopyPool() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {

		enableCors(&writer)

		poolID, err := strconv.Atoi(request.FormValue("id"))
		if err != nil {
			http.Error(writer, "poolID: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		name := request.FormValue("name")
		if name == "" {
			http.Error(writer, "name: empty name passed", http.StatusUnprocessableEntity)
			return
		}

		procs, err := strconv.Atoi(request.FormValue("procs"))
		if err != nil {
			http.Error(writer, "procs: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		count, err := strconv.Atoi(request.FormValue("count"))
		if err != nil {
			http.Error(writer, "count: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		cpu, err := strconv.Atoi(request.FormValue("cpu"))
		if err != nil {
			http.Error(writer, "cpu: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		memory, err := strconv.Atoi(request.FormValue("memory"))
		if err != nil {
			http.Error(writer, "memory: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		newPoolInfo := &CopyPoolInfo{
			name:   name,
			procs:  procs,
			count:  count,
			cpu:    cpu,
			memory: memory,
			id:     poolID,
		}

		err = monitor.analyzer.CopyPool(newPoolInfo)
		if err != nil {
			http.Error(writer, err.Error(), 500)
			return
		}

		writer.Write([]byte("ok"))
	})
}

// DeletePool godoc
//
//	@Summary		Delete existing pool
//	@Description	Delete existing pool and all it's data
//	@Tags			pools
//	@Param			id					query		integer	true	"Existing pool ID"
//	@Success		200		{object}	string
//	@Failure		500		{object}	string
//	@Router			/api/delete_pool	[delete]
func (monitor *Monitor) DeletePool() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)

		poolID, err := strconv.Atoi(r.FormValue("id"))
		if err != nil {
			http.Error(w, "poolID: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}

		monitor.analyzer.DeletePool(poolID)

		w.Write([]byte("ok"))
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
<br/>
<a href="/swagger/index.html">show api</a> 
<form action="/api/add_task" method="post" enctype="multipart/form-data">
	<p><input type="file" name="reproducer">
	<p><button type="submit">Submit task</button>
</form> 
</body>
</html>
`
