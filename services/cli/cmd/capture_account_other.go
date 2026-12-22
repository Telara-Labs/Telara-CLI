//go:build !windows

package cmd

func requireSystemAccount() error { return nil }
