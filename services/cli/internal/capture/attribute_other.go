//go:build !darwin && !windows

package capture

func hostProcessView() (processView, error) { return nil, ErrUnsupportedPlatform }
