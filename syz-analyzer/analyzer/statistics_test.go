package main

import (
	"testing"
)

func TestParsePrograms(t *testing.T) {
	data := make([]ProgramJSON, 0)
	program := getTestProgram(t)
	want := Program{
		id:        ProgramHash(program),
		name:      "test",
		prog:      program,
		dateAdded: currentTime(),
	}
	data = append(data, ProgramJSON{
		ID:   ProgramHash(program),
		Name: "test",
		Prog: string(program.Serialize()),
	})

	analyzer := createTestAnalyzer(t)
	stats := NewStatistics(analyzer, "", 0)

	stats.ParsePrograms(data)

	if len(analyzer.programs) != 1 {
		t.Errorf("wrong programs array size, got: %d, want: %d", len(analyzer.programs), 1)
	}

	got, ok := analyzer.programs[ProgramHash(program)]
	if !ok {
		t.Errorf("test program wasn't added to programs map")
	}
	if got.id != want.id || got.name != want.name || string(got.prog.Serialize()) != string(want.prog.Serialize()) {
		t.Errorf("test program was parsed incorrectly, got: %++v, want: %++v", got, want)
	}
}
