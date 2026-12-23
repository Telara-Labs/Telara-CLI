package capture

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows/registry"
)

func fileOwnerUID(os.FileInfo) (uint32, bool) { return 0, false }

func readRegistryTransparent() (*TransparentSettings, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, DeviceTransparentRegistryKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("managed device policy: %w", err)
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil, fmt.Errorf("managed device policy values: %w", err)
	}
	values := map[string]any{}
	for _, name := range names {
		_, kind, err := key.GetValue(name, nil)
		if err != nil {
			return nil, fmt.Errorf("managed device policy %s: %w", name, err)
		}
		switch kind {
		case registry.DWORD, registry.QWORD:
			number, _, err := key.GetIntegerValue(name)
			if err != nil {
				return nil, fmt.Errorf("managed device policy %s: %w", name, err)
			}
			values[name] = number
		case registry.SZ:
			word, _, err := key.GetStringValue(name)
			if err != nil {
				return nil, fmt.Errorf("managed device policy %s: %w", name, err)
			}
			values[name] = word
		default:
			return nil, fmt.Errorf("managed device policy %s has a type that is not documented", name)
		}
	}
	return transparentFromPolicyValues(values)
}
