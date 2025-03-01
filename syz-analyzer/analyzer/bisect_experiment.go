package main

type BisectExperiment struct {
	analyzer  *Analyzer
	name      string
	tasks     []Task
	pools     []int
	repeat    int
	err       string
	isRunning bool
}

func NewBisectExperiment(analyzer *Analyzer, name string, programs []*ProgramRepeat, pools []int, repeat int, err string) *BisectExperiment {
	tasks := make([]Task, 0)

	for _, data := range programs {
		task := Task{
			program:         data.program.prog,
			id:              name + ":" + data.program.name,
			experimentID:    name,
			localRepeat:     data.repeat,
			localRepeatBase: data.repeat,
			isInfinite:      repeat == -1,
			repeat:          repeat,
		}
		tasks = append(tasks, task)
	}

	return &BisectExperiment{
		analyzer:  analyzer,
		name:      name,
		tasks:     tasks,
		pools:     pools,
		repeat:    repeat,
		err:       err,
		isRunning: false,
	}
}

func (experiment *BisectExperiment) Name() string {
	return experiment.name
}

func (*BisectExperiment) Type() string {
	return "bisect"
}

func (experiment *BisectExperiment) Run() {

}

func (experiment *BisectExperiment) Stop() {

}
