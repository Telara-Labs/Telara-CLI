//go:build windows

package cmd

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func requireSystemAccount() error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read the current account: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	if !user.User.Sid.Equals(system) {
		return fmt.Errorf("install capture with the Telara installer (msiexec /i telara.msi ENROLL_TOKEN=...), which enrolls this computer as the system account")
	}
	return nil
}
