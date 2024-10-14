package main

import (
	"testing"
)

func Tasks(t *testing.T) []*Task {
	return []*Task{
		{id: "1", isInfinite: true},
		{id: "2", isInfinite: false, repeat: 0},
		{id: "3", isInfinite: true},
		{id: "4", isInfinite: false, repeat: 1},
		{id: "5", isInfinite: false, repeat: 2},
	}
}

func TestPush(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}
	tasks := Tasks(t)

	for _, task := range tasks {
		tq.push(0, task)
	}

	result := tq.getAllTasks(0)
	if result == nil {
		t.Errorf("Result was incorrect, got: %v, want: %v", result, tasks)
	}
	for id := range result {
		if result[id].id != tasks[id].id {
			t.Errorf("Result was incorrect, got: %v, want: %v", result, tasks)
			break
		}
	}
}

func TestPushTwice(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}
	tasks := Tasks(t)

	for _, task := range tasks {
		tq.push(0, task)
	}
	newTask := *tasks[0]
	tq.push(0, &newTask)

	result := tq.getAllTasks(0)
	if result == nil {
		t.Errorf("Result was incorrect, got: %v, want: %v", result, tasks)
	}
	for id := range result {
		if result[id].id != tasks[id].id {
			t.Errorf("Result was incorrect, got: %v, want: %v", result, tasks)
			break
		}
	}
}

func TestGetAndPop(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}

	tasks := Tasks(t)

	for _, task := range tasks {
		tq.push(0, task)
	}

	var tests = []struct {
		name  string
		input string
		want  []*Task
	}{
		{"remove infinite task", "1", []*Task{tasks[1], tasks[2], tasks[3], tasks[4], tasks[0]}},
		{"remove finite task", "2", []*Task{tasks[2], tasks[3], tasks[4], tasks[0]}},
		{"remove infinite task again", "3", []*Task{tasks[3], tasks[4], tasks[0], tasks[2]}},
		{"remove finite task again", "4", []*Task{tasks[4], tasks[0], tasks[2], tasks[3]}},
	}

	for id, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result_task, err := tq.getAndPop(0)
			result := tq.getAllTasks(0)

			if err != nil {
				t.Errorf("%v", err)
			}
			if result_task != tasks[id] {
				t.Errorf("Result was incorrect, got: %v, want: %v", result_task, tasks[0])
			}
			if result == nil {
				t.Errorf("Result was incorrect, got: %v, want: %v", result, tt.want)
			}
			if len(result) != len(tt.want) {
				t.Errorf("Result was incorrect, got: %v, want: %v", result, tt.want)
			}
			for id := range result {
				if result[id].id != tt.want[id].id {
					t.Errorf("Result was incorrect, got: %v, want: %v", result, tt.want)
					break
				}
			}
		})
	}

}

func TestContains(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}
	tasks := Tasks(t)
	for _, task := range tasks {
		tq.push(0, task)
	}

	var tests = []struct {
		name  string
		input string
		want  bool
	}{
		{"1 should be true", "1", true},
		{"3 should be true", "3", true},
		{"-1 should be false", "-1", false},
		{"100 should be false", "100", false},
		{"5 should be true", "5", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ans := tq.contains(tt.input)
			if ans != tt.want {
				t.Errorf("Result was incorrect, got: %v, want: %v", ans, tt.want)
			}
		})
	}
}

func TestStop(t *testing.T) {
	tasks := Tasks(t)

	var tests = []struct {
		name  string
		input string
		want  []*Task
	}{
		{"remove first task", "1", tasks[1:]},
		{"remove last task", "5", tasks[:4]},
		{"remove middle task", "3", []*Task{tasks[0], tasks[1], tasks[3], tasks[4]}},
		{"remove middle task again", "2", []*Task{tasks[0], tasks[2], tasks[3], tasks[4]}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tq := &TasksQueue{make(map[int]*VMInfo)}
			tq.queue[0] = &VMInfo{}
			tq.queue[0].tasks = tasks

			tq.stop(tt.input)

			ans := tq.getAllTasks(0)

			if len(ans) != len(tt.want) {
				t.Errorf("Result was incorrect, got: %v, want: %v", ans, tt.want)
			}
			for id := range ans {
				if ans[id].id != tt.want[id].id {
					t.Errorf("Result was incorrect, got: %v, want: %v", ans, tt.want)
				}
			}
		})
	}
}

func TestStopEmpty(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}
	tasks := Tasks(t)
	for _, task := range tasks {
		tq.push(0, task)
	}

	err := tq.stop("10000")

	if err == nil {
		t.Errorf("Result was incorrect, got: nil, want: error")
	}
}

func TestGetAnyTasksList(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}
	tasks := Tasks(t)
	for _, task := range tasks {
		tq.push(0, task)
	}

	want := tasks

	ans := tq.getAnyTasksList()

	for id := range ans {
		if ans[id].id != want[id].id {
			t.Errorf("Result was incorrect, got: %v, want: %v", ans, want)
		}
	}
}

func TestGetAnyTasksListEmpty(t *testing.T) {
	tq := &TasksQueue{make(map[int]*VMInfo)}

	ans := tq.getAnyTasksList()
	if ans != nil {
		t.Errorf("Result was incorrect, got: %v, want: %v", ans, nil)
	}
}
