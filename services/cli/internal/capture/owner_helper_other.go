//go:build !linux

package capture

import (
	"context"
	"fmt"
	"net"
)

func RunOwnerEvidenceHelper(context.Context) error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func RunOwnerEvidenceWorker() error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func RunOwnerIdentityWorker() error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func RunOwnerServiceWorker(uint32, int) error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func RunOwnerReadinessWorker(int) error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func ConfigureProtectedCaptureService(context.Context, uint32, bool) error {
	return fmt.Errorf("protected capture service requires Linux")
}

func ConfigureProtectedCaptureSandboxService(context.Context, uint32) error {
	return fmt.Errorf("protected capture service requires Linux")
}

func InstallProtectedCaptureAssets(string) error {
	return fmt.Errorf("protected capture service requires Linux")
}

func InstallStandaloneCaptureBinary(string) error {
	return fmt.Errorf("standalone protected capture requires Linux")
}

func RunStandaloneSandbox(context.Context, []uint32) error {
	return fmt.Errorf("standalone protected capture requires Linux")
}

func RecoverStandaloneSandbox(uint32) error {
	return fmt.Errorf("standalone protected capture requires Linux")
}

func InstallAndRestartProtectedCaptureAssets(context.Context, string) error {
	return fmt.Errorf("protected capture service requires Linux")
}

func StartProtectedCaptureChannel(context.Context) (<-chan error, error) {
	return nil, fmt.Errorf("protected capture service requires Linux")
}

func BeginRootSandboxEvidence() (func(), error) {
	return nil, fmt.Errorf("root sandbox owner evidence requires Linux")
}

func RunRootSandboxOwnerWorker() error {
	return fmt.Errorf("root sandbox owner evidence requires Linux")
}

func RunStandaloneCaptureChild(uint32) error {
	return fmt.Errorf("standalone protected capture requires Linux")
}

func CheckProtectedCaptureServiceStopped(context.Context, uint32) error {
	return fmt.Errorf("protected capture service requires Linux")
}

func CheckOwnerHelperSocket() error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func CheckOwnerHelperSocketForPort(int) error {
	return fmt.Errorf("capture owner evidence helper requires Linux")
}

func identifyViaOwnerHelper(net.Conn) (int, recordedCaller, error) {
	return 0, recordedCaller{}, fmt.Errorf("capture owner evidence helper requires Linux")
}
