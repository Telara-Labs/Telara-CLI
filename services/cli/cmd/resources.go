package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/AlecAivazis/survey/v2"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	resourcesJSON   bool
	resourcesFilter string
)

func filterResources(resources []connectorResource, text string) []connectorResource {
	text = strings.ToLower(text)
	out := []connectorResource{}
	for _, r := range resources {
		if text == "" || strings.Contains(strings.ToLower(r.Name+" "+r.Connection+" "+r.Technology+" "+r.ConnectorName), text) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b connectorResource) int {
		return strings.Compare(a.ConnectorName+"\x00"+a.Name+"\x00"+a.ResourceID, b.ConnectorName+"\x00"+b.Name+"\x00"+b.ResourceID)
	})
	return out
}

func writeResources(out io.Writer, resources []connectorResource, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"resources": resources})
	}
	w := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RESOURCE\tTYPE\tCONNECTOR\tCONNECT")
	for _, r := range resources {
		how := "telara connect " + r.Name
		if r.Unsupported != "" {
			how = "not available: " + r.Unsupported
		} else if !connectable(r.Engine) {
			how = "use the connector address directly"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Name, r.Technology, r.ConnectorName, how)
	}
	return w.Flush()
}

func resourceOptions(resources []connectorResource) ([]string, map[string]connectorResource) {
	var options []string
	byLabel := map[string]connectorResource{}
	for _, r := range resources {
		if r.Unsupported != "" || !connectable(r.Engine) {
			continue
		}
		label := fmt.Sprintf("%s  %s  (%s)  %s  port %d  %s  [%d]", r.Name, r.Technology, r.ConnectorName, r.ResourceID, r.Port, r.Selector, len(options)+1)
		byLabel[label] = r
		options = append(options, label)
	}
	return options, byLabel
}

func pickResource(resources []connectorResource) (connectorResource, error) {
	options, byLabel := resourceOptions(resources)
	if len(options) == 0 {
		return connectorResource{}, errors.New("no connection open to you takes a local client")
	}
	var choice string
	if err := survey.AskOne(&survey.Select{Message: "Connect to", Options: options}, &choice); err != nil {
		return connectorResource{}, err
	}
	return byLabel[choice], nil
}

var resourcesCmd = &cobra.Command{
	Use:   "resources",
	Short: "List every resource your policy opens through a Telara connector",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		all, _, err := dbResources(cmd.Context())
		if err != nil {
			return err
		}
		found := filterResources(all, resourcesFilter)
		if err := writeResources(cmd.OutOrStdout(), found, resourcesJSON); err != nil {
			return err
		}
		if resourcesJSON || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			return nil
		}
		connect := false
		if err := survey.AskOne(&survey.Confirm{Message: "Connect to one now?"}, &connect); err != nil || !connect {
			return err
		}
		chosen, err := pickResource(found)
		if err != nil {
			return err
		}
		return runSelectedConnection(cmd, chosen, "", nil)
	},
}

func init() {
	resourcesCmd.Flags().BoolVar(&resourcesJSON, "json", false, "print the list as JSON")
	resourcesCmd.Flags().StringVar(&resourcesFilter, "filter", "", "keep resources containing this text")
	rootCmd.AddCommand(resourcesCmd)
}
