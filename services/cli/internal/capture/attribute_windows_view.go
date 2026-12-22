//go:build windows

package capture

func hostProcessView() (processView, error) { return windowsView{}, nil }
