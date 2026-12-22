package workflowfile

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"

	"gopkg.in/yaml.v3"
)

//go:embed schema.json
var schemaJSON []byte

const (
	apiVersion = "telara.dev/v1"
	kind       = "Workflow"
)

type shape struct {
	Ref    string            `json:"ref"`
	Items  *shape            `json:"items"`
	Fields map[string]*shape `json:"fields"`
	Values *shape            `json:"values"`
}

var (
	identityFields = []string{"name", "description", "category", "catalogAgent", "tags", "definedAtScopeType", "definedAtScopeId"}
	specFields     = []string{"triggers", "phases", "agentSettings", "notificationConfig", "attachedPolicyIds", "mcpConfigId", "hitlGates", "responseFormats", "investigation", "response", "workflowDefinition"}
	serverFields   = []string{"id", "tenantId", "resourceId", "agentDefinitionId", "Number", "status", "isActive", "active", "createdBy", "createdAt", "updatedAt", "changelog", "canRun", "capabilitiesEvaluated"}
)

type Workflow struct {
	APIVersion string         `yaml:"apiVersion"`
	Kind       string         `yaml:"kind"`
	Metadata   map[string]any `yaml:"metadata"`
	Spec       map[string]any `yaml:"spec"`
}

func (w *Workflow) Name() string {
	name, _ := w.Metadata["name"].(string)
	return name
}

func definitions() (map[string]*shape, error) {
	var out map[string]*shape
	if err := json.Unmarshal(schemaJSON, &out); err != nil {
		return nil, fmt.Errorf("workflow schema: %w", err)
	}
	return out, nil
}

func check(value any, s *shape, defs map[string]*shape, path string) error {
	if s == nil {
		return fmt.Errorf("workflow schema is incomplete at %s", path)
	}
	if s.Ref != "" {
		target, ok := defs[s.Ref]
		if !ok || target == nil {
			return fmt.Errorf("workflow schema reference %q is missing at %s", s.Ref, path)
		}
		return check(value, target, defs, path)
	}
	if value == nil {
		return nil
	}
	switch {
	case s.Fields != nil:
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be an object", path)
		}
		keys := make([]string, 0, len(object))
		for k := range object {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			field, known := s.Fields[k]
			if !known {
				return fmt.Errorf("unknown field %s.%s", path, k)
			}
			if err := check(object[k], field, defs, path+"."+k); err != nil {
				return err
			}
		}
	case s.Items != nil:
		list, ok := value.([]any)
		if !ok {
			return fmt.Errorf("%s must be a list", path)
		}
		for i, item := range list {
			if err := check(item, s.Items, defs, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case s.Values != nil:
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be an object", path)
		}
		for k, v := range object {
			if err := check(v, s.Values, defs, path+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Workflow) Validate() error {
	if w.APIVersion != apiVersion || w.Kind != kind {
		return fmt.Errorf("apiVersion must be %s and kind %s", apiVersion, kind)
	}
	if w.Name() == "" {
		return errors.New("metadata.name is required")
	}
	defs, err := definitions()
	if err != nil {
		return err
	}
	create := defs["agent_serviceCreateAgentDefinitionRequest"]
	if create == nil || create.Fields == nil {
		return errors.New("workflow schema has no agent definition request")
	}
	for section, part := range map[string]struct {
		values  map[string]any
		allowed []string
	}{"metadata": {w.Metadata, identityFields}, "spec": {w.Spec, specFields}} {
		allowed := &shape{Fields: map[string]*shape{}}
		for _, name := range part.allowed {
			allowed.Fields[name] = create.Fields[name]
		}
		values := part.values
		if values == nil {
			values = map[string]any{}
		}
		if err := check(values, allowed, defs, section); err != nil {
			return err
		}
	}
	return nil
}

func Parse(data []byte) (*Workflow, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var w Workflow
	if err := decoder.Decode(&w); err != nil {
		return nil, fmt.Errorf("workflow file: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("workflow file holds more than one document")
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	return &w, nil
}

func FromServer(definition, version map[string]any) (*Workflow, error) {
	defs, err := definitions()
	if err != nil {
		return nil, err
	}
	for name, record := range map[string]map[string]any{"agent_serviceAgentDefinition": definition, "agent_serviceAgentDefinitionVersion": version} {
		if err := check(record, &shape{Ref: name}, defs, name); err != nil {
			return nil, fmt.Errorf("the gateway returned a field this CLI does not know, update the CLI: %w", err)
		}
	}
	w := &Workflow{APIVersion: apiVersion, Kind: kind, Metadata: map[string]any{}, Spec: map[string]any{}}
	known := map[string]bool{}
	for _, list := range [][]string{identityFields, specFields, serverFields} {
		for _, name := range list {
			known[name] = true
		}
	}
	for _, record := range []map[string]any{definition, version} {
		for name := range record {
			if !known[name] {
				return nil, fmt.Errorf("the gateway field %q has no place in a workflow file, update the CLI", name)
			}
		}
	}
	for _, name := range identityFields {
		if v, ok := definition[name]; ok {
			w.Metadata[name] = v
		}
	}
	for _, name := range specFields {
		if v, ok := version[name]; ok {
			w.Spec[name] = v
		} else if v, ok := definition[name]; ok {
			w.Spec[name] = v
		}
	}
	for _, name := range []string{"hitlGates", "responseFormats"} {
		list, ok := w.Spec[name].([]any)
		if !ok {
			continue
		}
		rows := make([]any, len(list))
		for i, item := range list {
			row, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("spec.%s[%d] must be an object", name, i)
			}
			config := map[string]any{}
			for k, v := range row {
				switch k {
				case "id", "agentDefinitionId", "createdAt", "updatedAt":
				default:
					config[k] = v
				}
			}
			rows[i] = config
		}
		w.Spec[name] = rows
	}
	return w, w.Validate()
}

func (w *Workflow) Marshal() ([]byte, error) { return yaml.Marshal(w) }

func SameSpec(a, b map[string]any) (bool, error) {
	normalize := func(spec map[string]any) (any, error) {
		raw, err := json.Marshal(spec)
		if err != nil {
			return nil, err
		}
		var out any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		return prune(out), nil
	}
	left, err := normalize(a)
	if err != nil {
		return false, err
	}
	right, err := normalize(b)
	if err != nil {
		return false, err
	}
	return reflect.DeepEqual(left, right), nil
}

func prune(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			if p := prune(item); p != nil {
				out[k] = p
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		if len(v) == 0 {
			return nil
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = prune(item)
		}
		return out
	case string:
		if v == "" {
			return nil
		}
	case bool:
		if !v {
			return nil
		}
	case float64:
		if v == 0 {
			return nil
		}
	}
	return value
}
