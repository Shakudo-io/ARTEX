//go:build !unix

package main

import "fmt"

func sysUmask() func() { return func() {} }

func protectedSocket(string) error { return fmt.Errorf("Unix storage socket required") }
