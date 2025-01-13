package syz_analyzer

import "github.com/google/syzkaller/pkg/ipc"

type ProgramArgs struct {
	Pool, VM     int
	TaskID       string
	ExperimentID string
	Info         *ipc.ProgInfo
	Hanged       bool
	Error        []byte
	Report       []byte
}

type ProgramResults struct {
	Prog         []byte
	TaskID       string
	ExperimentID string
}
