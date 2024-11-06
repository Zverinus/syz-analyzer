package main

import (
	"bufio"
	"os"
	"time"

	"github.com/google/syzkaller/pkg/log"
)

var globalLogger *SharedLogger

type SharedLogger struct {
	sharedReader *os.File
	sharedWriter *os.File
	listeners    []*chan string
}

func NewSharedLogger() *SharedLogger {
	sharedReader, sharedWriter, err := os.Pipe()
	if err != nil {
		log.Fatalf("failed to open os pipe")
	}

	logger := &SharedLogger{sharedReader, sharedWriter, []*chan string{}}
	go logger.runInfiniteScanner()

	return logger
}

func (logger *SharedLogger) runInfiniteScanner() {
	scanner := bufio.NewScanner(logger.sharedReader)
	for {
		if scanner.Scan() {
			for _, ls := range logger.listeners {
				*ls <- scanner.Text()
			}
		}
	}
}

func (logger *SharedLogger) writeMessage(str string) {
	if str == "" {
		return
	}

	if str[len(str)-1] != '\n' {
		str = str + "\n"
	}
	str = "[" + time.Now().Format("2006-01-02 15:04:05") + "] " + str
	logger.sharedWriter.Write([]byte(str))
}

func (logger *SharedLogger) addListener(ls *chan string) {
	logger.listeners = append(logger.listeners, ls)
}

func shlog(str string) {
	if globalLogger == nil {
		globalLogger = NewSharedLogger()
	}

	globalLogger.writeMessage(str)
}

func shlogAdd(ls *chan string) {
	if globalLogger == nil {
		globalLogger = NewSharedLogger()
	}

	globalLogger.addListener(ls)
}
