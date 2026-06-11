import json
from pathlib import Path

from threelb.adapters.mcp import parse_config


def test_parse_config_extracts_servers_and_identities(tmp_path: Path):
    config = tmp_path / ".mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"],
                        "env": {"GITHUB_TOKEN": "ghp_x"},
                    },
                    "crm": {
                        "type": "http",
                        "url": "https://mcp.internal-crm.example.com/sse",
                    },
                    "fetcher": {
                        "command": "python3",
                        "args": ["-m", "mcp_server_fetch"],
                    },
                    "local": {
                        "command": "python3",
                        "args": ["./tools/acme_server.py"],
                    },
                }
            }
        )
    )

    servers = {s.name: s for s in parse_config(config)}

    assert set(servers) == {"github", "crm", "fetcher", "local"}
    assert servers["local"].identity == "acme_server.py"

    github = servers["github"]
    assert github.transport == "stdio"
    # npx runner unwrapped, version qualifier stripped: this is the known-tools DB key
    assert github.identity == "@modelcontextprotocol/server-github"
    assert github.env == {"GITHUB_TOKEN": "ghp_x"}

    crm = servers["crm"]
    assert crm.transport == "http"
    assert crm.identity == "mcp.internal-crm.example.com"

    fetcher = servers["fetcher"]
    assert fetcher.transport == "stdio"
    assert fetcher.identity == "mcp_server_fetch"
