package cmdrunner

import (
	"bufio"
	"errors"
	"os/exec"

	"github.com/google/syzkaller/syz-analyzer/shlogger"
)

// runAndMonitor executes certain command and prints execution logs
func RunAndMonitor(cmd *exec.Cmd) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		shlogger.Logf("error getting stdout pipe: %s", err.Error())
		return errors.New("error getting stdout pipe: " + err.Error())
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		shlogger.Logf("error getting stderr pipe: %s", err.Error())
		return errors.New("error getting stderr pipe: " + err.Error())
	}

	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			shlogger.Logf("[stdout] %s", scanner.Text())
		}
		close(stdoutDone)
	}()

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			shlogger.Logf("[stderr] %s", scanner.Text())
		}
		close(stderrDone)
	}()

	shlogger.Logf("Run command: %s", cmd.String())
	if err := cmd.Run(); err != nil {
		shlogger.Logf("Command run with error: %s", err.Error())
		return errors.New("Command run with error: " + err.Error())
	}

	<-stdoutDone
	<-stderrDone

	shlogger.Logf("Finish command: %s", cmd.String())

	return err
}

func RunAndGetOutput(cmd *exec.Cmd) (string, error) {
	result := ""
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		shlogger.Logf("error getting stdout pipe: %s", err.Error())
		return "", errors.New("error getting stdout pipe: " + err.Error())
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		shlogger.Logf("error getting stderr pipe: %s", err.Error())
		return "", errors.New("error getting stderr pipe: " + err.Error())
	}

	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			shlogger.Logf("[stdout] %s", scanner.Text())
			result += scanner.Text() + "\n"
		}
		close(stdoutDone)
	}()

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			shlogger.Logf("[stderr] %s", scanner.Text())
			result += scanner.Text() + "\n"
		}
		close(stderrDone)
	}()

	shlogger.Logf("Run command: %s", cmd.String())
	if err := cmd.Run(); err != nil {
		shlogger.Logf("Command run with error: %s", err.Error())
		return "", errors.New("Command run with error: " + err.Error())
	}

	<-stdoutDone
	<-stderrDone

	shlogger.Logf("Finish command: %s", cmd.String())

	return result, nil
}
