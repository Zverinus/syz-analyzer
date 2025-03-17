package main

import (
	"testing"
)

func TestAddExperiment(t *testing.T) {
	stats := NewStatistics(nil, "", nil, 0)
	want := Result{name: "test", experimentInfo: &ExperimentInfo{
		programs:      []*ProgramRepeat{{program: nil, repeat: 1}},
		pools:         []int{1, 2, 3},
		repeat:        1,
		algorithmFlag: 1,
	}}

	stats.addExperiment("test", []*ProgramRepeat{{program: nil, repeat: 1}}, []int{1, 2, 3}, []string{""}, 1, 1)

	got := stats.results["test"]
	if got.name != want.name {
		t.Errorf("Result was incorrect name, got: %v, want: %v", got.name, want.name)
	}
	if got.experimentInfo.algorithmFlag != want.experimentInfo.algorithmFlag {
		t.Errorf("Result was incorrect algorithmFlag, got: %v, want: %v", got.experimentInfo.algorithmFlag, want.experimentInfo.algorithmFlag)
	}
	if got.experimentInfo.repeat != want.experimentInfo.repeat {
		t.Errorf("Result was incorrect repeat, got: %v, want: %v", got.experimentInfo.repeat, want.experimentInfo.repeat)
	}
	for i := range len(got.experimentInfo.pools) {
		if got.experimentInfo.pools[i] != want.experimentInfo.pools[i] {
			t.Errorf("Result was incorrect pools, got: %+v, want: %+v", got.experimentInfo.pools, want.experimentInfo.pools)
		}
	}
	for i := range len(got.experimentInfo.programs) {
		if got.experimentInfo.programs[i].repeat != want.experimentInfo.programs[i].repeat {
			t.Errorf("Result was incorrect pools, got: %+v, want: %+v", got.experimentInfo.programs, want.experimentInfo.programs)
		}
	}
}

func TestDeleteExperiment(t *testing.T) {
	stats := NewStatistics(nil, "", nil, 0)

	stats.addExperiment("test1", []*ProgramRepeat{{program: nil, repeat: 1}}, []int{1, 2, 3}, []string{""}, 1, 1)
	stats.addExperiment("test2", []*ProgramRepeat{{program: nil, repeat: 1}}, []int{1, 2, 3}, []string{""}, 1, 1)

	stats.deleteExperiment("test1")
	stats.deleteExperiment("test2")

	if stats.results["test1"] != nil {
		t.Errorf("Result was incorrect, got: %v, want: %v", stats.results["test1"].name, nil)
	}
	if stats.results["test2"] != nil {
		t.Errorf("Result was incorrect, got: %v, want: %v", stats.results["test2"].name, nil)
	}
}

func TestSetRunning(t *testing.T) {
	stats := NewStatistics(nil, "", nil, 0)

	stats.addExperiment("test", []*ProgramRepeat{{program: nil, repeat: 1}}, []int{1, 2, 3}, []string{""}, 1, 1)

	stats.setRunning("test", true)

	if stats.results["test"].isRunning != true {
		t.Errorf("Result was incorrect, got: %v, want: %v", stats.results["1"].isRunning, true)
	}

	stats.setRunning("test", false)

	if stats.results["test"].isRunning != false {
		t.Errorf("Result was incorrect, got: %v, want: %v", stats.results["1"].isRunning, false)
	}
}
