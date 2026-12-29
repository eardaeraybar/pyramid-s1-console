//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// Use UTF-8 so non-ASCII text renders correctly in the console.
func init() {
	windows.SetConsoleOutputCP(65001)
	windows.SetConsoleCP(65001)
}

// detachConsole closes the console window and sends what the Go runtime prints (a crash) to f.
func detachConsole(f *os.File) {
	h := windows.Handle(f.Fd())
	windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, h)
	windows.SetStdHandle(windows.STD_ERROR_HANDLE, h)
	windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call()
}
