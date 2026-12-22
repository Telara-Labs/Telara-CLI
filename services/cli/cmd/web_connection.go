package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"
)

func webEndpoint(ctx context.Context, name string) (r connectorResource, url, token string, err error) {
	resources, token, err := dbResources(ctx)
	if err != nil {
		return r, "", "", err
	}
	if r, err = pickConnection(resources, name, dbConnectorName); err != nil {
		return r, "", "", err
	}
	url, err = webURL(r, dbHost)
	return r, url, token, err
}

func webURL(r connectorResource, host string) (string, error) {
	if r.Engine != "http" {
		return "", fmt.Errorf("%s connections are not opened over HTTPS; see telara db", r.Technology)
	}
	if r.Unsupported != "" {
		return "", fmt.Errorf("%s connections take no native client: %s", r.Technology, r.Unsupported)
	}
	host, err := connectionHost(r, host)
	if err != nil {
		return "", err
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(r.Port)), nil
}

func connectionFlags(commands ...*cobra.Command) {
	for _, c := range commands {
		c.Flags().StringVar(&dbConnectorName, "connector", "", "connector that serves the connection")
		c.Flags().StringVar(&dbHost, "host", "", "connector hostname to connect to")
	}
}

func writePrivate(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".telara-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(content); err == nil {
		err = f.Chmod(0o600)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
