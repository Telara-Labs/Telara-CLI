<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
  <img alt="Telara" src="docs/logo-light.png" height="52">
</picture>

# Telara CLI

```text
████████╗███████╗██╗      █████╗ ██████╗  █████╗ 
╚══██╔══╝██╔════╝██║     ██╔══██╗██╔══██╗██╔══██╗
   ██║   █████╗  ██║     ███████║██████╔╝███████║
   ██║   ██╔══╝  ██║     ██╔══██║██╔══██╗██╔══██║
   ██║   ███████╗███████╗██║  ██║██║  ██║██║  ██║
   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
```

The official command-line interface for [Telara](https://telara.dev). Connect your AI coding tools to your organization's MCP configurations — Claude Code, Cursor, Windsurf, and VS Code are configured automatically on login.

[![npm](https://img.shields.io/npm/v/@telara-cli/cli?label=npm&color=7c3aed)](https://www.npmjs.com/package/@telara-cli/cli)
[![GitHub release](https://img.shields.io/github/v/release/Telara-Labs/Telara-CLI?label=release&color=7c3aed)](https://github.com/Telara-Labs/Telara-CLI/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-7c3aed.svg)](LICENSE)

---

## Installation

### npm (recommended)

```bash
npm install -g @telara-cli/cli
```

### Homebrew

```bash
brew install Telara-Labs/tap/telara
```

### Shell script

```bash
# macOS / Linux
curl -fsSL https://get.telara.dev/install.sh | sh

# Windows (PowerShell)
irm https://get.telara.dev/windows | iex
```

### GitHub Releases

Download pre-built binaries from the [releases page](https://github.com/Telara-Labs/Telara-CLI/releases).

| Platform | Architectures |
|----------|--------------|
| macOS | x86_64, ARM64 (Apple Silicon) |
| Linux | x86_64, ARM64 |
| Windows | x86_64, ARM64 |

---

## Quick start

```bash
# 1. Log in — auto-connects your installed tools (Layer 1)
telara login

# 2. Verify everything is working
telara doctor
```

That's it. On first login, the CLI detects your installed AI tools and connects them to your organization's default MCP configuration.

---

## Three-layer configuration

Telara configs are applied in three layers — each overrides the one below:

| Layer | Name | How it's set | Scope |
|-------|------|-------------|-------|
| **1** | Managed | Automatic on `telara login` | Organization-wide |
| **2** | Global | `telara config global <name>` | All your projects |
| **3** | Project | `telara config project <name>` | Single directory |

Resolution order: **Project > Global > Managed**

---

## Commands

### Workflows as YAML

```bash
telara workflow export <name> > workflow.yaml
telara workflow import workflow.yaml
```

Import matches by name. It creates the workflow if none has that name, does nothing if the spec is unchanged, and otherwise publishes and activates a new version. A file with an unknown field, or with metadata that differs from the existing workflow, is refused. IDs of credentials, policies and MCP configurations belong to one workspace, so replace them before importing into another.

### Authentication

| Command | Description |
|---------|-------------|
| `telara login` | Sign in via browser (device flow) or `--token <tlrc_...>` — auto-connects tools |
| `telara logout` | Revoke token, save MCP configs, and remove local credentials |
| `telara whoami` | Show current user, organization, and token prefix |

### Configuration

| Command | Description |
|---------|-------------|
| `telara config` | Show what's configured at each layer and which tools are connected |
| `telara config list` | List MCP configurations you have access to |
| `telara config show <name>` | Show data sources, deployments, policies, and MCP URL |
| `telara config global <name>` | Set your global configuration (Layer 2) |
| `telara config project <name>` | Set a project-specific configuration for the current directory (Layer 3) |
| `telara config keys <name>` | List active API keys (read-only) |

### Provisioning (admin)

Generate credentials for environments where the CLI isn't available.

| Command | Description |
|---------|-------------|
| `telara otlp` | Mint a tenant MCP key and print `OTEL_*` exports (Claude Code, Cowork, frameworks). Alias: `telara provision otlp` |
| `telara provision claude-web` | Credentials for Claude.ai (Anthropic Organization Connector) |
| `telara provision ci` | Service account key for CI/CD pipelines |
| `telara provision managed` | Config for enterprise MDM / GPO fleet deployment |
| `telara provision otlp` | Same as `telara otlp` |

### Diagnostics

| Command | Description |
|---------|-------------|
| `telara doctor` | Check connectivity, auth, and tool configuration |
| `telara version` | Print version, commit hash, and build date |
| `telara update` | Self-update to the latest release |

---

## Global flags

| Flag | Description |
|------|-------------|
| `-v, --verbose` | Print full HTTP responses on errors |

---

## Supported agent tools

| Tool | Detected automatically | Global config | Project config |
|------|----------------------|---------------|----------------|
| Claude Code | ✓ | ✓ | ✓ |
| Cursor | ✓ | ✓ | ✓ |
| Windsurf | ✓ | ✓ | ✓ |
| VS Code | ✓ | ✓ (user profile) | ✓ |
| Codex | ✓ | ✓ | ✓ |
| Gemini CLI | ✓ | ✓ | ✓ |
| Amazon Q | ✓ | ✓ | ✓ |
| OpenCode | ✓ | ✓ | ✓ |
| Grok | ✓ | ✓ | ✓ |

---

## Agent messaging

Agent sessions in any client connected to Telara can see and message each other. Nothing else needs to be installed.

1. Ask any connected agent to turn on agent messaging. That covers all your sessions in every client. Ask it to turn messaging off to stop.
2. Ask a session to message another one, for example "ask my Codex session if the parser is done". The other session is told on its next Telara call.

It reaches your own sessions. Your organization's policy can also let it reach your team or the whole organization, or turn it off.

To message between sessions on one machine without a Telara connection, use `telara coordination serve` or the open source [vibrations](https://github.com/Telara-Labs/vibrations) command. With `--hosted`, the same tools also reach sessions on other machines.

## System requirements

- macOS, Linux, or Windows (x86_64 or ARM64)
- Node.js >= 14 (for npm installation only)

---

## Development

```bash
cd services/cli
go mod tidy
go build ./cmd/server
./server version
```

### Tests

```bash
cd services/cli
go test ./... -v -timeout 60s
```

---

## Documentation

- [Telara docs](https://telara.dev/docs)
- [CLI installation guide](https://docs.telara.dev/mcp-clients/cli)

## License

MIT

## Capture beside other network clients

`telara capture status` lists the VPN and gateway clients it finds (Tailscale, Cloudflare WARP, Zscaler, Netskope, GlobalProtect and Cisco Secure Client) and the traffic each one keeps from capture. When one of them takes traffic away before capture sees it, status reports `not enforced`. mDNS and AirDrop are not captured.
