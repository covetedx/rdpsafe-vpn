//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleProcessList   = modKernel32.NewProc("GetConsoleProcessList")
	modUser32                   = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW             = modUser32.NewProc("MessageBoxW")
)

func isStandaloneConsole() bool {
	var pids [4]uint32
	r1, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return r1 == 1
}

func showErrorAlert(title, message string) {
	if !isStandaloneConsole() {
		return
	}
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(message)
	const mbOK = 0x00000000
	const mbIconError = 0x00000010
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOK|mbIconError)
}

func fatalExit(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	showErrorAlert("RDPSafe VPN", msg)
	os.Exit(1)
}
