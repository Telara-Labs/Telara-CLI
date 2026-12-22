package api

import "context"

type DeviceEnrollment struct {
	Secret          string `json:"secret"`
	InstallationKey string `json:"installation_key"`
	SerialNumber    string `json:"serial_number,omitempty"`
	OSUser          string `json:"os_user"`
	Hostname        string `json:"hostname,omitempty"`
}

type DeviceEnrolled struct {
	DeviceToken string `json:"device_token"`
	DeviceID    string `json:"device_id"`
}

func (c *Client) EnrollDevice(ctx context.Context, e DeviceEnrollment) (DeviceEnrolled, error) {
	var out DeviceEnrolled
	err := c.do(ctx, "POST", "/v1/cli/devices/enroll", e, &out)
	return out, err
}
