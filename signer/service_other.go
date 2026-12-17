//go:build !windows

package main

func service(c Config) bool { return false }
