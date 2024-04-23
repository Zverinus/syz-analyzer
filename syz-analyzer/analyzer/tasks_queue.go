package main

import (
	"fmt"
	"github.com/google/syzkaller/prog"
	"log"
)

type Task struct {
	program    *prog.Prog
	id         int64
	isInfinite bool
	repeat     int
}

// TasksQueue realises a queue of tasks for each virtual machine.
type TasksQueue struct {
	queue map[int][]*Task
}

// push adds task to execution queue of vm.
func (tq *TasksQueue) push(vmID int, task *Task) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = make([]*Task, 0)
	}

	tq.queue[vmID] = append(tq.queue[vmID], task)
}

// getAndPop returns an id of task for execution by vm.
func (tq *TasksQueue) getAndPop(vmID int) (*Task, error) {
	if tq.queue[vmID] == nil || len(tq.queue[vmID]) == 0 {
		err := fmt.Errorf("tasks queue of vm %d is empty", vmID)
		return nil, err
	}
	task := tq.queue[vmID][0]
	tq.queue[vmID] = tq.queue[vmID][1:]

	if task.isInfinite {
		tq.push(vmID, task)
	} else if task.repeat > 0 {
		task.repeat--
		tq.push(vmID, task)
	} else {
		log.Printf("task %d is finished", task.id)
	}

	return task, nil
}

// isEmpty checks whether tasks of vm are done.
func (tq *TasksQueue) isEmpty(vmID int) bool {
	if tq.queue[vmID] == nil || len(tq.queue[vmID]) == 0 {
		return true
	}
	return len(tq.queue[vmID]) == 0
}
