package main

import (
	"errors"
	"fmt"
	"github.com/google/syzkaller/prog"
	"log"
)

type Task struct {
	program    *prog.Prog
	id         string
	isInfinite bool
	repeat     int
}

// TasksQueue realises a queue of tasks for each virtual machine.
type TasksQueue struct {
	queue  map[int][]*Task
	paused map[int]map[string]*Task
}

// push adds task to execution queue of vm.
func (tq *TasksQueue) push(vmID int, task *Task) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = make([]*Task, 0)
	}

	tq.queue[vmID] = append(tq.queue[vmID], task)
}

// pushAll adds task to execution queue of every wm.
func (tq *TasksQueue) pushAll(task *Task) {
	for vmID := range tq.queue {
		tq.push(vmID, task)
	}
}

func (tq *TasksQueue) stop(taskID string) error {
	isStopped := false
	for vmID, queue := range tq.queue {
		for index, queueTask := range queue {
			if queueTask.id == taskID {
				if index == 0 {
					tq.queue[vmID] = queue[index+1:]
				} else if index == len(queue)-1 {
					tq.queue[vmID] = queue[:index]
				} else {
					tq.queue[vmID] = queue[:index]
					tq.queue[vmID] = append(tq.queue[vmID], queue[index+1:]...)
				}
				isStopped = true
			}
		}
	}
	if !isStopped {
		return errors.New("there is no such task in tasks queue")
	}
	return nil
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
