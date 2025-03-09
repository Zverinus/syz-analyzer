package main

import (
	"errors"
	"fmt"
	"sync"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
)

// TasksQueue realises a queue of tasks for each virtual machine.
type TasksQueue struct {
	queue map[int]*VMInfo
}

type VMInfo struct {
	tasks     []*Task
	isWaiting bool
	wg        sync.WaitGroup
}

type Task struct {
	program         *prog.Prog
	id              string
	experimentID    string
	isInfinite      bool
	repeat          int
	localRepeat     int
	localRepeatBase int
}

// push adds task to execution queue of vm.
func (tq *TasksQueue) push(vmID int, task *Task) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = &VMInfo{
			tasks:     make([]*Task, 0),
			isWaiting: false,
		}
	}

	info := tq.queue[vmID]

	// check whether this task already exists
	for _, data := range info.tasks {
		if data.id == task.id {
			return
		}
	}

	info.tasks = append(info.tasks, task)

	if info.isWaiting {
		info.isWaiting = false
		info.wg.Done()
	}
}

// pushAll adds task to execution queue of every wm.
func (tq *TasksQueue) pushAll(task *Task) {
	for vmID := range tq.queue {
		tq.push(vmID, task)
	}
}

func (tq *TasksQueue) getAllTasks(vmID int) []*Task {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = &VMInfo{
			tasks:     make([]*Task, 0),
			isWaiting: false,
		}
	}

	return tq.queue[vmID].tasks
}

func (tq *TasksQueue) back(vmID int) *Task {
	len := len(tq.queue[vmID].tasks)
	if len == 0 {
		return nil
	}
	return tq.queue[vmID].tasks[len-1]
}

func (tq *TasksQueue) contains(taskID string) bool {
	contains := false
	for _, info := range tq.queue {
		for _, task := range info.tasks {
			if task.id == taskID {
				contains = true
				break
			}
		}
		if contains {
			break
		}
	}

	return contains
}

func (tq *TasksQueue) set(vmID int, tasks []*Task) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = &VMInfo{
			tasks:     make([]*Task, 0),
			isWaiting: false,
		}
	}
	tq.queue[vmID].tasks = tasks
}

func (tq *TasksQueue) removeIndex(tasks []*Task, index int) []*Task {
	ret := make([]*Task, 0)
	ret = append(ret, tasks[:index]...)
	return append(ret, tasks[index+1:]...)
}

// stop deletes task from execution queue of every vm.
func (tq *TasksQueue) stop(taskID string) error {
	isStopped := false
	for _, info := range tq.queue {
		tasks := info.tasks
		for index, queueTask := range info.tasks {
			if queueTask.id == taskID {
				tasks = tq.removeIndex(tasks, index)
				isStopped = true
			}
		}
		info.tasks = tasks
	}
	if !isStopped {
		return errors.New("there is no such task in tasks queue")
	}
	return nil
}

// getAndPop returns an id of task for execution by vm.
func (tq *TasksQueue) getAndPop(vmID int) (*Task, error) {
	if tq.queue[vmID] == nil || len(tq.queue[vmID].tasks) == 0 {
		err := fmt.Errorf("tasks queue of vm %d is empty", vmID)
		return nil, err
	}
	task := tq.queue[vmID].tasks[0]

	if task.localRepeat > 1 {
		task.localRepeat--
	} else {
		tq.queue[vmID].tasks = tq.removeIndex(tq.queue[vmID].tasks, 0)
		task.localRepeat = task.localRepeatBase

		if task.isInfinite {
			tq.push(vmID, task)
		} else if task.repeat > 1 {
			task.repeat--
			tq.push(vmID, task)
		} else {
			log.Logf(0, "task %s is finished", task.id)
		}
	}

	return task, nil
}

// wait pauses the process until tasks queue of the vmID is empty.
func (tq *TasksQueue) wait(vmID int) {
	if tq.queue[vmID] == nil {
		tq.queue[vmID] = &VMInfo{
			tasks:     make([]*Task, 0),
			isWaiting: false,
		}
	}
	info := tq.queue[vmID]
	if !info.isWaiting {
		info.isWaiting = true
		info.wg.Add(1)
	}
	info.wg.Wait()
}

// isEmpty checks whether tasks of vm are done.
func (tq *TasksQueue) isEmpty(vmID int) bool {
	if tq.queue[vmID] == nil {
		return true
	}
	return len(tq.queue[vmID].tasks) == 0
}

func (tq *TasksQueue) getAnyTasksList() []*Task {
	for k := range tq.queue {
		return tq.queue[k].tasks
	}
	return nil
}
