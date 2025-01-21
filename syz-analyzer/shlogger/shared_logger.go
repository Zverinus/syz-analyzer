package shlogger

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/log"
)

var globalLogger *SharedLogger

type SharedLogger struct {
	sharedReader  *os.File
	sharedWriter  *os.File
	listeners     []*chan string
	msgBuffer     []string
	msgBufferSize int
}

func newSharedLogger() *SharedLogger {
	sharedReader, sharedWriter, err := os.Pipe()
	if err != nil {
		log.Fatalf("failed to open os pipe")
	}

	logger := &SharedLogger{sharedReader, sharedWriter, []*chan string{}, []string{}, 1000}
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

	logger.addMsg(str)

	logger.sharedWriter.Write([]byte(str))
}

func (logger *SharedLogger) addListener(ls *chan string) {
	for i := 0; i < len(logger.msgBuffer); i++ {
		log.Logf(0, logger.msgBuffer[i])
		*ls <- logger.msgBuffer[i]
	}

	logger.listeners = append(logger.listeners, ls)
}

func (logger *SharedLogger) setMsgBufferSize(sz int) {
	logger.msgBufferSize = sz
	logger.fitMsgBuffer()
}

func (logger *SharedLogger) fitMsgBuffer() {
	if len(logger.msgBuffer) > logger.msgBufferSize {
		logger.msgBuffer = logger.msgBuffer[len(logger.msgBuffer)-logger.msgBufferSize:]
	}
}

func (logger *SharedLogger) addMsg(str string) {
	logger.msgBuffer = append(logger.msgBuffer, str)
	logger.fitMsgBuffer()
}

func Log(str string) {
	if globalLogger == nil {
		globalLogger = newSharedLogger()
	}

	globalLogger.writeMessage(str)
}

func Logf(str string, args ...interface{}) {
	if globalLogger == nil {
		globalLogger = newSharedLogger()
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, str, args...)

	res := sb.String()
	globalLogger.writeMessage(res)
}

func Add(ls *chan string) {
	if globalLogger == nil {
		globalLogger = newSharedLogger()
	}

	globalLogger.addListener(ls)
}

func SetBufSz(sz int) {
	if globalLogger == nil {
		globalLogger = newSharedLogger()
	}

	globalLogger.setMsgBufferSize(sz)
}
