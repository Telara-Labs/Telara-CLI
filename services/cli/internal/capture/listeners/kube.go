package listeners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

func ServeKubernetes(ctx context.Context, ln net.Listener, target Target, report func(error)) error {
	return serveHTTP(ctx, ln, target, report, func(out *http.Request, token string) {
		out.Header.Set("Authorization", "Bearer "+token)
	})
}

var kubeSections = []struct{ list, body string }{{"clusters", "cluster"}, {"users", "user"}, {"contexts", "context"}}

func scalar(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func mapping(pairs ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Content: pairs}
}

func lookup(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func readKubeconfig(path string) (*yaml.Node, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return mapping(scalar("apiVersion"), scalar("v1"), scalar("kind"), scalar("Config")), nil
	}
	if err != nil {
		return nil, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s cannot be read, so it is left unchanged: %w", path, err)
	}
	var more yaml.Node
	if err := decoder.Decode(&more); err == nil {
		return nil, fmt.Errorf("%s holds several documents, so it is left unchanged", path)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s is not a kubeconfig, so it is left unchanged", path)
	}
	return doc.Content[0], nil
}

func section(root *yaml.Node, name string) (*yaml.Node, error) {
	list := lookup(root, name)
	if list == nil {
		list = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, scalar(name), list)
	}
	if list.Kind == yaml.ScalarNode && list.Tag == "!!null" {
		*list = yaml.Node{Kind: yaml.SequenceNode}
	}
	if list.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("%q in the kubeconfig is not a list", name)
	}
	return list, nil
}

func entryName(entry *yaml.Node) string {
	if entry.Kind != yaml.MappingNode {
		return ""
	}
	if n := lookup(entry, "name"); n != nil {
		return n.Value
	}
	return ""
}

func AddKubeContext(path, name, server string) error {
	root, err := readKubeconfig(path)
	if err != nil {
		return err
	}
	bodies := map[string]*yaml.Node{
		"cluster": mapping(scalar("server"), scalar(server)),
		"user":    mapping(),
		"context": mapping(scalar("cluster"), scalar(name), scalar("user"), scalar(name)),
	}
	for _, s := range kubeSections {
		list, err := section(root, s.list)
		if err != nil {
			return err
		}
		for _, entry := range list.Content {
			if entryName(entry) == name {
				return fmt.Errorf("%s already has a %s named %q; it is not overwritten", path, s.body, name)
			}
		}
		list.Content = append(list.Content, mapping(scalar("name"), scalar(name), scalar(s.body), bodies[s.body]))
		list.Style = 0
	}
	return writeYAML(path, root)
}

func RemoveKubeContext(path, name, server string) error {
	root, err := readKubeconfig(path)
	if err != nil {
		return err
	}
	clusters := lookup(root, "clusters")
	ours := false
	if clusters != nil {
		for _, entry := range clusters.Content {
			if entryName(entry) != name {
				continue
			}
			if body := lookup(entry, "cluster"); body != nil {
				if v := lookup(body, "server"); v != nil && v.Value == server {
					ours = true
				}
			}
		}
	}
	if !ours {
		return nil
	}
	for _, s := range kubeSections {
		list := lookup(root, s.list)
		if list == nil {
			continue
		}
		kept := list.Content[:0]
		for _, entry := range list.Content {
			if entryName(entry) != name {
				kept = append(kept, entry)
			}
		}
		list.Content = kept
	}
	if current := lookup(root, "current-context"); current != nil && current.Value == name {
		current.Value = ""
	}
	return writeYAML(path, root)
}

func writeYAML(path string, root *yaml.Node) error {
	out, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	return replaceFile(path, out)
}

func replaceFile(path string, content []byte) error {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".telara-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	mode := fs.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	_, werr := temp.Write(content)
	if err := errors.Join(werr, temp.Chmod(mode), temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
