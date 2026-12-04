#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the SPIFFE Workload API against a local SPIRE installation."""

from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from integration import (
    BACKEND, CLIENT, DOMAIN, address, echo_server, endpoint,
    request, spawn, start_proxy, wait_for,
)


def cli(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=5)
    if result.returncode:
        raise RuntimeError(f"SPIRE {args[1]} failed: {result.stderr}")
    return result.stdout


def start_spire(stack, work, bin_dir):
    server = bin_dir / "spire-server"
    agent = bin_dir / "spire-agent"
    server_sock = work / "server.sock"
    server_dir = work / "server"
    server_dir.mkdir()
    _, port = address()
    server_config = work / "server.conf"
    server_config.write_text(f'''
server {{
    bind_address = "127.0.0.1"
    bind_port = "{port}"
    socket_path = "{server_sock}"
    trust_domain = "{DOMAIN}"
    data_dir = "{server_dir}"
    log_level = "WARN"
}}
plugins {{
    DataStore "sql" {{ plugin_data {{
        database_type = "sqlite3"
        connection_string = "{server_dir}/store.sqlite3"
    }} }}
    NodeAttestor "join_token" {{ plugin_data {{}} }}
    KeyManager "memory" {{ plugin_data {{}} }}
}}
''')
    process = spawn(stack, work / "server.log", server, "run", "-config", server_config)
    wait_for("server socket", server_sock.exists, process)
    bundle = work / "bundle.pem"
    bundle.write_text(cli(server, "bundle", "show", "-socketPath", server_sock, "-format", "pem"))
    sockets = {}
    for name, identity in (("client", CLIENT), ("backend", BACKEND)):
        agent_dir = work / name
        agent_dir.mkdir()
        agent_sock = work / f"{name}.sock"
        token = cli(server, "token", "generate", "-socketPath", server_sock).split()[1]
        parent = f"spiffe://{DOMAIN}/spire/agent/join_token/{token}"
        cli(server, "entry", "create", "-socketPath", server_sock, "-parentID", parent,
            "-spiffeID", identity, "-selector", f"unix:uid:{os.getuid()}")
        config = work / f"{name}.conf"
        config.write_text(f'''
agent {{
    trust_domain = "{DOMAIN}"
    data_dir = "{agent_dir}"
    socket_path = "{agent_sock}"
    server_address = "127.0.0.1"
    server_port = "{port}"
    trust_bundle_path = "{bundle}"
    log_level = "WARN"
}}
plugins {{
    NodeAttestor "join_token" {{ plugin_data {{}} }}
    KeyManager "memory" {{ plugin_data {{}} }}
    WorkloadAttestor "unix" {{ plugin_data {{}} }}
}}
''')
        process = spawn(stack, work / f"{name}-agent.log", agent, "run", "-config", config,
                        "-joinToken", token)
        wait_for(f"{name} workload socket", agent_sock.exists, process)
        sockets[name] = agent_sock
    return sockets


def check_forwarding(stack, work, binary, sockets, *, managed):
    bind = address()
    inbound = {
        "role": "inbound",
        "listen": endpoint(address()),
        "targets": [endpoint(echo_server(stack, b"spire\n"))],
        "peer_ids": [CLIENT],
        "connect_timeout_ms": 1000,
    }
    outbound = {
        "role": "outbound",
        "listen": endpoint(bind),
        "targets": [inbound["listen"]],
        "peer_ids": [BACKEND],
        "connect_timeout_ms": 1000,
    }
    mode = "managed" if managed else "single"
    for config, workload in ((inbound, "backend"), (outbound, "client")):
        start_proxy(stack, work, binary, f"{mode}-{workload}", sockets[workload],
                    {"listeners": [config]} if managed else config, workload_api=True)
    assert request(bind) == b"spire\n", f"{mode} listeners could not relay using SPIRE"
    print(f"PASS: SPIFFE Workload API with {mode} listeners")


if __name__ == "__main__":
    binary, spire_bin = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="exordos-link-spire-", dir="/tmp") as name:
        directory = Path(name)
        try:
            with ExitStack() as stack:
                sockets = start_spire(stack, directory, spire_bin)
                check_forwarding(stack, directory, binary, sockets, managed=False)
                check_forwarding(stack, directory, binary, sockets, managed=True)
        except Exception:
            for log in sorted(directory.glob("*.log")):
                print(f"--- {log.name} ---\n{log.read_text()}", file=sys.stderr)
            raise
