package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/display"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/workflowfile"
)

var workflowCmd = &cobra.Command{
	Use:   "workflow",
	Short: "Export and import workflows as YAML",
	Long: `Keep workflows in source control or move them between environments.

  telara workflow export <name> > triage.yaml
  telara workflow import triage.yaml

Import matches a workflow by name. An unchanged file does nothing; a changed one
publishes a new active version. Identity fields (description, tags, scope) are
set when the workflow is created.`,
}

var workflowExportCmd = &cobra.Command{
	Use:   "export <name>",
	Short: "Write a workflow and its active version as YAML",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, err := newAuthenticatedClient()
		if err != nil {
			return err
		}
		definition, err := findWorkflow(context.Background(), client, args[0])
		if err != nil {
			return err
		}
		if definition == nil {
			return fmt.Errorf("no workflow is named %q", args[0])
		}
		id, _ := definition["id"].(string)
		version, err := client.ActiveAgentVersion(context.Background(), id)
		if err != nil {
			return err
		}
		file, err := workflowfile.FromServer(definition, version)
		if err != nil {
			return err
		}
		raw, err := file.Marshal()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	},
}

var workflowImportCmd = &cobra.Command{
	Use:   "import <file>",
	Short: "Create a workflow from YAML, or publish its changes",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		raw, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		file, err := workflowfile.Parse(raw)
		if err != nil {
			return err
		}
		client, err := newAuthenticatedClient()
		if err != nil {
			return err
		}
		ctx := context.Background()
		existing, err := findWorkflow(ctx, client, file.Name())
		if err != nil {
			return err
		}
		if existing == nil {
			body := map[string]any{}
			for k, v := range file.Metadata {
				body[k] = v
			}
			for k, v := range file.Spec {
				body[k] = v
			}
			created, err := client.CreateAgentDefinitionRecord(ctx, body)
			if err != nil {
				return err
			}
			if err := verifyWorkflowImport(ctx, client, created, file); err != nil {
				return fmt.Errorf("workflow was created but verification failed; inspect it before retrying: %w", err)
			}
			display.PrintSuccess("Created " + file.Name())
			return nil
		}
		id, _ := existing["id"].(string)
		version, err := client.ActiveAgentVersion(ctx, id)
		if err != nil {
			return err
		}
		current, err := workflowfile.FromServer(existing, version)
		if err != nil {
			return err
		}
		sameMetadata, err := workflowfile.SameSpec(current.Metadata, file.Metadata)
		if err != nil {
			return err
		}
		if !sameMetadata {
			return fmt.Errorf("metadata of %q differs from the workflow; import changes only spec", file.Name())
		}
		same, err := workflowfile.SameSpec(current.Spec, file.Spec)
		if err != nil {
			return err
		}
		if same {
			display.PrintInfo(file.Name() + " is unchanged")
			return nil
		}
		if err := client.PublishAgentVersion(ctx, id, file.Spec); err != nil {
			return err
		}
		if err := verifyWorkflowImport(ctx, client, existing, file); err != nil {
			return fmt.Errorf("workflow version was published but verification failed; inspect it before retrying: %w", err)
		}
		display.PrintSuccess("Published a new version of " + file.Name())
		return nil
	},
}

func verifyWorkflowImport(ctx context.Context, client *api.Client, definition map[string]any, expected *workflowfile.Workflow) error {
	id, ok := definition["id"].(string)
	if !ok || id == "" {
		return fmt.Errorf("workflow id is missing")
	}
	stored, err := client.AgentDefinitionRecord(ctx, id)
	if err != nil {
		return err
	}
	version, err := client.ActiveAgentVersion(ctx, id)
	if err != nil {
		return err
	}
	actual, err := workflowfile.FromServer(stored, version)
	if err != nil {
		return err
	}
	metadataMatches, err := workflowfile.SameSpec(actual.Metadata, expected.Metadata)
	if err != nil {
		return err
	}
	specMatches, err := workflowfile.SameSpec(actual.Spec, expected.Spec)
	if err != nil {
		return err
	}
	if !metadataMatches || !specMatches {
		return fmt.Errorf("saved workflow differs from the imported file")
	}
	return nil
}

func findWorkflow(ctx context.Context, client *api.Client, name string) (map[string]any, error) {
	records, err := client.AgentDefinitionRecords(ctx)
	if err != nil {
		return nil, err
	}
	var found []map[string]any
	for _, record := range records {
		if record["name"] == name {
			found = append(found, record)
		}
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("%d workflows are named %q", len(found), name)
	}
	if len(found) == 0 {
		return nil, nil
	}
	return found[0], nil
}

func init() {
	workflowCmd.AddCommand(workflowExportCmd)
	workflowCmd.AddCommand(workflowImportCmd)
	rootCmd.AddCommand(workflowCmd)
}
