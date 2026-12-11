//go:build !windows

package main

import (
	"fmt"
	"log"
	"os"
)

func fatalExit(format string, args ...any) {
	log.Print(fmt.Sprintf(format, args...))
	os.Exit(1)
}
