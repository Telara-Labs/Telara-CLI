//go:build !windows

package capture

import (
	"context"
	"net"
)

func runHosted(ctx context.Context, run func(context.Context) error) error { return run(ctx) }

func hostServing(int) error { return nil }

func hostEnrolled() error { return nil }

func RemoveWindowsSettings() error { return nil }

func identifyForPlatform(conn net.Conn) (int, recordedCaller, error) { return platformIdentify(conn) }
