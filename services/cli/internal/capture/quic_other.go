//go:build !linux

package capture

import (
	"context"
	"errors"
)

func (p *Proxy) serveQUICQueue(context.Context, uint16, uint32) error {
	return errors.New("transparent capture is Linux only")
}
