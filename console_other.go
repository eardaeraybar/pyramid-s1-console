//go:build !windows

package main

import "os"

func detachConsole(*os.File) {}
