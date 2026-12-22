package listeners

import (
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

var ErrKubeConflict = errors.New("configuration conflict")

type KubeExec struct {
	Name                       string
	Server, ServerName, CAFile string
	Command                    string
	Args                       []string
}

func (k KubeExec) bodies() map[string]*yaml.Node {
	cluster := mapping(scalar("server"), scalar(k.Server))
	if k.ServerName != "" {
		cluster.Content = append(cluster.Content, scalar("tls-server-name"), scalar(k.ServerName))
	}
	if k.CAFile != "" {
		cluster.Content = append(cluster.Content, scalar("certificate-authority"), scalar(k.CAFile))
	}
	args := &yaml.Node{Kind: yaml.SequenceNode}
	for _, a := range k.Args {
		args.Content = append(args.Content, scalar(a))
	}
	return map[string]*yaml.Node{
		"cluster": cluster,
		"user": mapping(scalar("exec"), mapping(
			scalar("apiVersion"), scalar("client.authentication.k8s.io/v1"),
			scalar("command"), scalar(k.Command), scalar("args"), args,
			scalar("interactiveMode"), scalar("Never"))),
		"context": mapping(scalar("cluster"), scalar(k.Name), scalar("user"), scalar(k.Name)),
	}
}

func same(a, b *yaml.Node) bool {
	var x, y any
	if a.Decode(&x) != nil || b.Decode(&y) != nil {
		return false
	}
	xr, xerr := yaml.Marshal(x)
	yr, yerr := yaml.Marshal(y)
	return xerr == nil && yerr == nil && string(xr) == string(yr)
}

func LoginKubeContext(path string, k KubeExec) (previous string, err error) {
	root, err := readKubeconfig(path)
	if err != nil {
		return "", err
	}
	bodies := k.bodies()
	for _, s := range kubeSections {
		list, err := section(root, s.list)
		if err != nil {
			return "", err
		}
		i := slices.IndexFunc(list.Content, func(e *yaml.Node) bool { return entryName(e) == k.Name })
		if i < 0 {
			list.Content = append(list.Content, mapping(scalar("name"), scalar(k.Name), scalar(s.body), bodies[s.body]))
			list.Style = 0
			continue
		}
		if body := lookup(list.Content[i], s.body); body == nil || !same(body, bodies[s.body]) {
			return "", fmt.Errorf("%w: %s already has another %s named %q", ErrKubeConflict, path, s.body, k.Name)
		}
	}
	current := lookup(root, "current-context")
	if current == nil {
		current = scalar("")
		root.Content = append(root.Content, scalar("current-context"), current)
	}
	previous = current.Value
	current.SetString(k.Name)
	return previous, writeYAML(path, root)
}

func LogoutKubeContext(path string, k KubeExec, previous string) error {
	root, err := readKubeconfig(path)
	if err != nil {
		return err
	}
	bodies := k.bodies()
	for _, s := range kubeSections {
		list := lookup(root, s.list)
		if list == nil {
			continue
		}
		for _, entry := range list.Content {
			if entryName(entry) != k.Name {
				continue
			}
			if body := lookup(entry, s.body); body == nil || !same(body, bodies[s.body]) {
				return fmt.Errorf("%w: the %s %q was changed, so it is left in place", ErrKubeConflict, s.body, k.Name)
			}
		}
		list.Content = slices.DeleteFunc(list.Content, func(e *yaml.Node) bool { return entryName(e) == k.Name })
	}
	if current := lookup(root, "current-context"); current != nil && current.Value == k.Name {
		current.SetString(previous)
	}
	return writeYAML(path, root)
}
