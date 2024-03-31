package main

import (
	"fmt"
)

// TasksQueue realises a queue of tasks for each virtual machine.
type TasksQueue struct {
	queue map[int][]int
	empty int
}

// push adds task to execution queue of vm.
func (tq *TasksQueue) push(vmID int, taskID int) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = make([]int, 0)
	}

	tq.queue[vmID] = append(tq.queue[vmID], taskID)
}

// getAndPop returns an id of task for execution by vm.
func (tq *TasksQueue) getAndPop(vmID int) (int, error) {
	if tq.queue[vmID] == nil || len(tq.queue[vmID]) == 0 {
		err := fmt.Errorf("tasks queue of vm %d is empty", vmID)
		return -1, err
	}
	taskID := tq.queue[vmID][0]
	tq.queue[vmID] = tq.queue[vmID][1:]

	return taskID, nil
}

// isEmpty checks whether tasks of vm are done.
func (tq *TasksQueue) isEmpty(vmID int) bool {
	if tq.queue[vmID] == nil || len(tq.queue[vmID]) == 0 {
		tq.empty++
		return true
	}
	if len(tq.queue[vmID]) == 0 {
		tq.empty++
	}
	return len(tq.queue[vmID]) == 0
}

// isFinished check whether all tasks are done.
func (tq *TasksQueue) isFinished() bool {
	return tq.empty == len(tq.queue)
}
