#!/usr/bin/env python3
"""Run a signed disposable Access fixture. Codex turns use a loopback-only mock model."""
import argparse
import asyncio
import json
from pathlib import Path
import platform
import plistlib
import select
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from contextlib import asynccontextmanager, contextmanager

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/access-acceptance"
APP = BUILD / "Build/Products/Debug/ZeroVault Dev.app"
HOST = APP / "Contents/MacOS/ZeroVault Dev"
ZV = APP / "Contents/Helpers/zv"
MCP_TOOLS = ["list_credentials", "run"]
REFUSED = object()
UNPAIRED = object()
PAIRING_ERROR = ("pairing not completed; verify the project vault, "
                 "ensure the local agent is running and MCP is not paused, then retry pairing")
MARKERS = (b"mock-delivery-marker", b"mock-pipe-marker", b"mock-unused-marker")


def contains_marker(output):
    return any(marker in output for marker in MARKERS)


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


@contextmanager
def child(args, **kwargs):
    # Keep read-ahead visible when two replies arrive in one pipe write.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0, **kwargs) as proc:
        proc.pending = bytearray()
        try:
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def exchange(proc, request=None, *, timeout=15):
    if request is not None:
        proc.stdin.write(request + b"\n")
        proc.stdin.flush()
    deadline = time.monotonic() + timeout
    pending = proc.pending
    limit = 1 << 20
    while True:
        end = pending.find(b"\n")
        if end >= 0:
            line = bytes(pending[:end]).strip()
            del pending[:end + 1]
            check(line and not contains_marker(line), "Empty response or plaintext in response")
            return line
        check(len(pending) < limit, "Local response exceeded the frame limit")
        remaining = deadline - time.monotonic()
        check(remaining > 0 and select.select([proc.stdout], [], [], remaining)[0],
              "Timed out waiting for a complete local response")
        chunk = proc.stdout.read(min(8192, limit - len(pending)))
        check(chunk, f"Unexpected EOF before the end of a response (exit {proc.poll()})")
        pending.extend(chunk)


def send_json(proc, message):
    proc.stdin.write(json.dumps(message).encode() + b"\n")
    proc.stdin.flush()


def bundle_version(helper):
    with (helper.parents[1] / "Info.plist").open("rb") as info:
        return plistlib.load(info)["CFBundleShortVersionString"]


@contextmanager
def mcp_client(project, env, helper=ZV, *, clean=False):
    with child([helper, "mcp"] + (["--clean-env"] if clean else []), cwd=project, env=env) as server:
        def call(number, method, params, *, wait=True):
            request = {"jsonrpc": "2.0", "method": method, "params": params}
            if number is not None:
                request["id"] = number
            send_json(server, request)
            if number is None:
                return

            def receive():
                response = json.loads(exchange(server))
                check(response.get("id") == number and "result" in response, "MCP protocol error")
                return response["result"]

            return receive() if wait else receive

        hello = call(1, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "access-acceptance", "version": "1"},
        })
        check(hello["serverInfo"]["version"] == bundle_version(helper), "MCP version differs from its host")
        call(None, "notifications/initialized", {})
        yield call


def check_argument_encoding(helper, home, env, cli):
    # A real CLI connects to an unsigned mock socket only for lossless arguments.
    cli.listen(1)
    for suffix, connects in [(b"\xff", False), ("\ufffd".encode(), True)]:
        result = subprocess.run([helper, "run", "--vault", "mock", "--set", "demo", "--",
                                 "/usr/bin/true", MARKERS[0] + suffix],
                                cwd=home, env=env, capture_output=True, timeout=10)
        check(result.returncode != 0 and not contains_marker(result.stdout + result.stderr),
              "Unexpected execution or argument disclosure")
        check(bool(select.select([cli], [], [], 0)[0]) == connects,
              "Argument encoding changed the broker connection decision")
        if connects:
            cli.accept()[0].close()
        else:
            check(b"UTF-8" in result.stderr, "Missing encoding error")


def check_bundle(app, bundle):
    helper = Path(app).resolve() / "Contents/Helpers/zv"
    with tempfile.TemporaryDirectory(dir="/private/tmp") as home, \
            socket.socket(socket.AF_UNIX) as cli, socket.socket(socket.AF_UNIX) as ssh:
        directory = Path(home, "Library", "Containers", bundle, "Data", "zv")
        directory.mkdir(parents=True)
        cli.bind(str(directory / "cli.sock"))
        ssh.bind(str(directory / "agent.sock"))
        env = {"HOME": home}
        lines = subprocess.check_output([helper, "doctor"], env=env, text=True, timeout=10).splitlines()
        check(lines[:3] == ["ZeroVault " + bundle, "ZeroVault CLI  socket detected", "ZeroVault SSH  socket detected"],
              f"Unexpected bundled socket locations for {bundle}")
        check_argument_encoding(helper, home, env, cli)
        with mcp_client(home, env, helper) as call:
            params = {"name": "list_credentials", "arguments": {"cwd": "/", "Cwd": home}}
            result = call(2, "tools/call", params)
            check(result.get("isError") and result["content"][0]["text"] == "invalid arguments",
                  "Ambiguous arguments not rejected at the protocol boundary")
            check(call(3, "ping", {}) == {}, "MCP did not recover after an invalid call")
            check_tools(call)
        print(f"PASS bundled CLI argument encoding, CLI and SSH sockets, MCP handshake and retry ({bundle})")


def check_tools(call):
    tools = call("tools", "tools/list", {})["tools"]
    check(sorted(t["name"] for t in tools) == MCP_TOOLS, "MCP tools")


def run_fixture(folder, mode, scenario, *, live_sleep=False, review=False):
    scope = 'ssh_key = ["fixture"]'
    if mode == "stdio" and scenario == "panels":
        scope += '\n[mcp.credentials]\ndemo = ["SAMPLE"]'
    project = folder / "project"
    project.mkdir(parents=True)
    (project / ".zv.toml").write_text(f'vault = "AccessFixture"\n{scope}\n')
    fixture = uuid.uuid4()
    bootstrap = f"{fixture}\n{uuid.uuid4()}".encode()
    command = [HOST, "--panels"] if scenario == "panels" else [HOST]
    if live_sleep:
        command.append("--system-sleep")
    with child(command, cwd=project) as host:
        sockets = Path(exchange(host, bootstrap).decode())
        check(sockets.name == "zv-" + str(fixture).upper()[:12], "Unexpected fixture directory")
        check(sockets.is_absolute() and (sockets / "cli.sock").is_socket(), "Host did not start")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(project),
               "ZV_SOCKET": str(sockets / "cli.sock"), "SSH_AUTH_SOCK": str(sockets / "agent.sock")}
        if scenario == "panels":
            asyncio.run(exercise_panels(project, host, env, mode, live_sleep, review))
            check(host.wait(timeout=5) == 0, "Workspace did not stop")
        elif mode == "codex":
            exercise_codex(project, host, env, bootstrap)
        else:
            exercise(project, host, sockets, bootstrap, env)
    check(not (project / "unexpected-execution").exists(), "Pending command executed")
    check(not sockets.exists(), "Host cleanup failed")


def cancellation_cases(project, credentials=()):
    args = {"cwd": str(project)}
    yield "list_credentials", args, args, {"credentials": list(credentials), "ssh_keys": ["fixture"]}

    def ssh(target):
        return dict(args, ssh_key="fixture", argv=["/usr/bin/ssh", "-G", "-F", "/dev/null", target])

    yield "run", ssh("cancel.invalid"), ssh("fixture.invalid"), {"exit_code": 0, "output_withheld": True}


@contextmanager
def codex_client(project, env, model=None):
    # No user config, login, remote models or real credentials. Codex writes its own MCP configuration.
    codex = shutil.which("codex")
    check(codex, "Codex CLI is required for --codex")
    home = Path(tempfile.mkdtemp(prefix="codex-", dir=project.parent))
    local = {"HOME": str(home), "CODEX_HOME": str(home), "PATH": "/usr/bin:/bin"}
    port = model.server_port if model else 1
    timeout = 45 if model else 3
    (home / "config.toml").write_text(f"""cli_auth_credentials_store = "file"
mcp_oauth_credentials_store = "file"
model_provider = "localmock"
[model_providers.localmock]
name = "Local mock"
base_url = "http://127.0.0.1:{port}/v1"
wire_api = "responses"
[analytics]
enabled = false
""")
    subprocess.run([codex, "mcp", "add", "zerovault", "--env", "ZV_SOCKET=" + env["ZV_SOCKET"],
                    "--env", "SSH_AUTH_SOCK=" + env["SSH_AUTH_SOCK"], "--", ZV, "mcp"],
                   env=local, cwd=project, check=True, timeout=10, stdout=subprocess.DEVNULL)
    with child([codex, "app-server", "--stdio", "-c", f"mcp_servers.zerovault.tool_timeout_sec={timeout}"],
               env=local, cwd=project, stderr=subprocess.DEVNULL) as client:
        def call(method, params, *, expect_error=False, wait=True):
            request_id = str(uuid.uuid4())
            send_json(client, {"method": method, "params": params, "id": request_id})

            def receive():
                deadline = time.monotonic() + 15
                while True:
                    reply = json.loads(exchange(client, timeout=deadline - time.monotonic()))
                    if reply.get("id") == request_id:
                        check(("error" in reply) == expect_error, f"Unexpected Codex result for {method}")
                        return reply.get("result")

            return receive() if wait else receive

        hello = call("initialize", {"clientInfo": {"name": "zv_test", "version": "1.0"},
                                    "capabilities": {"experimentalApi": True}})
        check(Path(hello["codexHome"]).samefile(home), "Codex did not use the isolated configuration")
        send_json(client, {"method": "initialized", "params": {}})
        settings = {"cwd": str(project), "ephemeral": True, "sandbox": "read-only"}
        if model:
            settings.update(modelProvider="localmock", model="gpt-5.4")
        session = call("thread/start", settings)
        thread = session["thread"]["id"]
        status = call("mcpServerStatus/list", {"threadId": thread, "serverName": "zerovault"})
        check(any(s["name"] == "zerovault" and sorted(s["tools"]) == MCP_TOOLS for s in status["data"]),
              "Codex did not discover the expected tools")
        yield call, thread, client


def exercise_codex(project, host, env, bootstrap):
    with codex_client(project, env) as (call, thread, _):
        for name, arguments, retry, expected in cancellation_cases(project):
            codex_tool(call, thread, host, name, arguments, cancel=True)
            check(codex_tool(call, thread, host, name, retry) == expected, f"Codex retry failed for {name}")
            verify_cancellation(host)
        check(exchange(host, b"check-mcp") == b"verified", "Codex audit failed")
        print("PASS Codex app-server discovery, pairing and SSH timeout cancellation, retries and audit")
        query = {"threadId": thread, "server": "zerovault", "tool": "list_credentials",
                 "arguments": {"cwd": str(project)}}
        before = call("mcpServer/tool/call", query)
        check(not before.get("isError"), "Lost Codex pairing before restart")
        with restart_host(project, host, env, bootstrap) as restarted:
            refused = call("mcpServer/tool/call", query, wait=False)
            check(exchange(restarted) == b"awaiting-pair", "Codex reused old approval")
            restarted.stdin.write(b"deny\n")
            check(refused().get("isError"), "Codex received data after denial")
            check(exchange(restarted, b"retry") == b"retry", "Missing Codex pairing refusal")
            check(call("mcpServer/tool/call", query) == before, "Codex did not recover after new approval")
        print("PASS same Codex thread re-pairs after host restart with a fresh audited connection")


def tool_payload(result, *, failed=False):
    check(not contains_marker(json.dumps(result).encode()), "Unexpected tool output")
    content = result["content"]
    check(len(content) == 1 and content[0]["type"] == "text" and result.get("structuredContent") is None,
          "Unexpected MCP response format")
    # Codex turn events report failure on the item, direct MCP replies use isError.
    if failed or result.get("isError"):
        check(content[0]["text"] == "no result obtained; check ZeroVault authorization and remote state to avoid duplicate execution. Reconnect after changing projects.",
              "Unexpected MCP error or data in refusal")
        return REFUSED
    return json.loads(content[0]["text"])


def verify_cancellation(host):
    # Check after the retry. Waiting for the old window to close first hides
    # races between client cancellation and host cleanup.
    check(exchange(host) == b"cancelled", "Cancellation did not reach the host")


def codex_tool(call, thread, host, name, arguments, cancel=False):
    params = {"threadId": thread, "server": "zerovault", "tool": name, "arguments": arguments}
    result = call("mcpServer/tool/call", params, expect_error=cancel)
    if cancel:
        check(exchange(host) == b"awaiting-cancel",
              f"Codex timeout did not cancel {name} on the host")
    else:
        return tool_payload(result)


def codex_turn(call, thread, client, model, host, name, arguments, cancel):
    turn = call("turn/start", {"threadId": thread, "input": [{"type": "text", "text": "Run the mock request"}]})
    turn_id = turn["turn"]["id"]
    call_id = model.request_tool(name, arguments)
    deadline = time.monotonic() + 15
    approved = False
    output = None
    acknowledged = interrupted = False
    interrupt_id = str(uuid.uuid4())
    while not (acknowledged and interrupted):
        message = json.loads(exchange(client, timeout=deadline - time.monotonic()))
        if message.get("id") == interrupt_id:
            check(cancel and "result" in message, "Codex failed to interrupt the turn")
            acknowledged = True
            continue
        method = message.get("method")
        params = message.get("params", {})
        if "id" in message:
            # Only the exact, one-time mock invocation may receive a simulated decision.
            meta = params.get("_meta", {})
            check(not approved and method == "mcpServer/elicitation/request" and
                  params.get("threadId") == thread and params.get("turnId") == turn_id and
                  params.get("serverName") == "zerovault" and meta.get("codex_approval_kind") == "mcp_tool_call" and
                  meta.get("tool_name") == name and meta.get("tool_params") == arguments,
                  "Unexpected Codex approval request")
            send_json(client, {"id": message["id"], "result": {"action": "accept", "content": {}}})
            approved = True
            if cancel:
                check(exchange(host, timeout=5) == b"awaiting-cancel", "Missing approval before turn interruption")
                send_json(client, {"id": interrupt_id, "method": "turn/interrupt",
                                   "params": {"threadId": thread, "turnId": turn_id}})
        elif method == "item/completed" and params["item"]["type"] == "mcpToolCall":
            item = params["item"]
            check(item["id"] == call_id and item["tool"] == name, "Unexpected Codex tool invocation")
            if cancel:
                check(item.get("result") is None, "Interrupted tool returned a result")
            else:
                check(item.get("result") is not None and output is None, "Missing or repeated Codex result")
                output = tool_payload(item["result"], failed=item["status"] == "failed")
                check(item["status"] == ("failed" if output is REFUSED else "completed"), "Unexpected Codex tool status")
                check(model.model_output(call_id) == item["result"]["content"][0]["text"],
                      "Model-visible output differs from the tool result")
        elif method == "turn/completed" and params["turn"]["id"] == turn_id:
            status = params["turn"]["status"]
            if cancel:
                check(approved and status == "interrupted", "Codex did not interrupt the pending turn")
                interrupted = True
                continue
            check(approved and status == "completed" and output is not None, "Missing approved Codex output")
            return output


@asynccontextmanager
async def tool_client(mode, project, host, env):
    if mode == "turn":
        from codex_turns import MockResponses
        with MockResponses(contains_marker) as model, codex_client(project, env, model) as (call, thread, client):
            approvals = interruptions = 0

            async def request_turn(name, arguments, cancel=False):
                nonlocal approvals, interruptions
                result = codex_turn(call, thread, client, model, host, name, arguments, cancel)
                approvals += 1  # codex_turn verifies exactly one matching client approval.
                interruptions += int(cancel)
                return result

            yield request_turn
            print(f"PASS Codex turns: {approvals} one-time mock client approvals, {interruptions} interrupted, "
                  f"{approvals - interruptions} model-visible outputs verified")
        return

    if mode == "codex":
        with codex_client(project, env) as (call, thread, _):
            async def codex_request(name, arguments, cancel=False):
                return codex_tool(call, thread, host, name, arguments, cancel)
            yield codex_request
        return

    if mode == "stdio":
        with mcp_client(project, env) as call:
            async def request(name, arguments, cancel=False):
                number = str(uuid.uuid4())
                result = call(number, "tools/call", {"name": name, "arguments": arguments}, wait=not cancel)
                if not cancel:
                    if name == "list_credentials" and result.get("isError") and result.get("content") == [
                        {"type": "text", "text": PAIRING_ERROR}
                    ] and result.get("structuredContent") is None:
                        return UNPAIRED
                    return tool_payload(result)
                check(exchange(host) == b"awaiting-cancel", "No pending approval")
                call(None, "notifications/cancelled", {"requestId": number})
            yield request
        return

    # The SDK sends cancellation itself. Keep its event loop free while waiting for the host.
    from mcp import ClientSession, StdioServerParameters, stdio_client
    server = StdioServerParameters(command=str(ZV), args=["mcp"], cwd=project, env=env)
    async with stdio_client(server) as streams, ClientSession(*streams, read_timeout_seconds=18) as client:
        hello = await client.initialize()
        check(hello.server_info.version == bundle_version(ZV), "SDK received a different host version")
        tools = await client.list_tools()
        check(sorted(tool.name for tool in tools.tools) == MCP_TOOLS, "SDK could not discover MCP tools")

        async def sdk_request(name, arguments, cancel=False):
            if not cancel:
                result = await client.call_tool(name, arguments)
                return tool_payload(result.model_dump(mode="json", by_alias=True))
            pending = asyncio.create_task(client.call_tool(name, arguments))
            try:
                check(await asyncio.to_thread(exchange, host) == b"awaiting-cancel", "No pending approval")
            finally:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            check(pending.cancelled(), "SDK call finished before cancellation")

        yield sdk_request


async def exercise_panels(project, host, env, mode, live_sleep, review):
    credentials = ["demo"] if mode == "stdio" else []
    async with tool_client(mode, project, host, env) as call:
        for name, arguments, retry, expected in cancellation_cases(project, credentials):
            await call(name, arguments, cancel=True)
            check(await call(name, retry) == expected, f"Unexpected {mode} result for {name}")
            verify_cancellation(host)
        check(await asyncio.to_thread(exchange, host, b"check-mcp") == b"locked", "Panel and Activity records disagree")
        print(f"PASS {mode} native MCP pairing and SSH panels, refocus, cancellation, retry and Activity IDs")
        caps = await call("list_credentials", {"cwd": str(project)})
        check(caps == {"credentials": credentials, "ssh_keys": ["fixture"]}, "Project scope changed after lock")
        followup = b"check-lifecycle" if mode == "stdio" else b"check-reconnect"
        check(await asyncio.to_thread(exchange, host, followup) == b"verified", "No fresh audited pairing")
        print(f"PASS {mode} lock, separate unlock and pairing panels, new connection and retained history")
        if mode == "stdio":
            _, _, ssh, _ = list(cancellation_cases(project))[-1]
            for event in ("sleep", "switch"):
                command = {"cwd": str(project), "credentials": credentials, "argv": ["/usr/bin/true"]}
                check(await call("run", command) == {"exit_code": 0, "output_withheld": True}, "Missing command approval")
                if review:
                    for _ in range(3):
                        check(await call("run", command) == {"exit_code": 0, "output_withheld": True}, "Missing session reuse")
                    check(exchange(host, b"review-window", timeout=30) == b"window-visible", "Review window unavailable")
                    print("READY Review the signed mock workspace, then close the window.", flush=True)
                    check(exchange(host, timeout=490) == b"window-closed", "Review window timed out")
                    print("PASS signed mock window closed. Record manual observations separately.")
                    return
                ready = exchange(host, b"check-grant")
                if live_sleep and event == "sleep":
                    check(ready == b"sleep-ready", "Workspace was not ready for sleep")
                    print("READY Put this Mac to sleep and wake it within ten minutes.", flush=True)
                    check(exchange(host, timeout=600) == b"ready-to-pair", "No wake notification")
                else:
                    check(ready == b"grant-active", "Missing active grant")
                    check(await call("run", ssh) is REFUSED, "Interrupted SSH selection returned a result")
                    if event == "sleep":
                        check(exchange(host) == b"sleeping", "Workspace did not lock on sleep")
                        check(await call("list_credentials", {"cwd": str(project)}) is UNPAIRED,
                              "A sleeping workspace disclosed a credential list")
                    check(exchange(host, b"wake" if event == "sleep" else None) == b"ready-to-pair",
                          "Workspace retained stale access")
                check(await call("list_credentials", {"cwd": str(project)}) == caps, "Pairing retry failed")
                check(exchange(host, b"check-pair") == b"paired", "Old pairing survived")
                print(f"PASS signed workspace {event}, grant and clipboard cleanup, fresh pairing")


def exercise(project, host, sockets, bootstrap, env):

    def invoke(*args, data=None, denied=False):
        result = subprocess.run(args, cwd=project, env=env, input=data, capture_output=True, timeout=15)
        check(not contains_marker(result.stdout + result.stderr), "Plaintext in child output")
        check((result.returncode != 0) == denied, f"Unexpected result from {args[0].name}: {args[1]}")
        return result.stdout

    report = invoke(ZV, "doctor")
    check("SSH_AUTH_SOCK points to the same socket as ZeroVault SSH".encode() in report and str(sockets).encode() not in report,
          "Doctor failed to identify the configured SSH socket privately")
    print("PASS signed doctor identifies ZeroVault SSH without disclosing paths")

    marker = MARKERS[0].decode()
    for args in [
        ("run", "--vars", "SAMPLE=" + marker),
        ("run", "--map", "SAMPLE=" + marker),
        ("run", "--file-var", "FILE=" + marker),
        ("run", "--redact=" + marker),
        ("vars", "--names-only=" + marker),
        ("vars", "--names-only", "--vault="),
        ("vars", "--names-only", "--set", ""),
        ("ssh", "--vault=", "--key", "fixture", "mock.invalid"),
        ("ssh", "--" + marker),
    ]:
        invoke(ZV, *args, denied=True)
    print("PASS signed CLI rejects invalid options without echoing their contents")

    with child([ZV, "mcp"], cwd=project, env=env, stderr=subprocess.PIPE) as server:
        server.stdout.close()
        server.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        check(server.wait(timeout=5) == 1, "Closed MCP output bypassed normal cleanup")
        check(not contains_marker(server.stderr.read()), "Plaintext after broken pipe")
    print("PASS closed MCP output returns an error without signal termination")

    with child([ZV, "mcp"], cwd=project, env=env) as server:
        # Leave stdin open. Termination must not depend on another frame or EOF.
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        check(json.loads(exchange(server, ping)).get("id") == 1, "Bridge did not start")
        server.terminate()
        check(server.wait(timeout=5) == 0, "MCP skipped cleanup on SIGTERM")
    print("PASS signed MCP bridge handles SIGTERM with stdin open")

    ssh_add = Path("/usr/bin/ssh-add")
    public = invoke(ssh_add, "-L")
    check(public.startswith(b"ssh-ed25519 ") and len(public.splitlines()) == 1, "Unexpected SSH identity")
    invoke(ssh_add, "-T", "/dev/stdin", data=public)
    config = invoke(ZV, "ssh", "--key", "fixture", "--", "-G", "-F", "/dev/null", "fixture.invalid")
    check(b"identityagent SSH_AUTH_SOCK" in config, "Scoped agent was not selected")
    print("PASS OpenSSH signing and scoped zv ssh configuration")

    names = invoke(ZV, "vars", "--json", "--set", "demo")
    check(not contains_marker(names) and json.loads(names) == {
        "vault": "AccessFixture", "sets": [{"name": "demo", "variables": ["SAMPLE"]}],
        "ssh_keys": [{"name": "fixture"}]},
          "Unexpected CLI metadata")
    nested = project / "nested"
    nested.mkdir()
    alias = project.parent / "alias"
    alias.symlink_to(nested, target_is_directory=True)
    (alias.parent / ".zv.toml").write_text('vault = "AccessFixture"\nvars = []\nssh_key = []\n')
    via_alias = subprocess.run([ZV, "vars", "--json", "--set", "demo"], cwd=alias,
                               env={**env, "PWD": str(alias)}, capture_output=True, timeout=15)
    check(via_alias.returncode == 0 and not contains_marker(via_alias.stdout + via_alias.stderr)
          and json.loads(via_alias.stdout) == json.loads(names), "Directory alias changed the CLI capability list")
    print("PASS signed CLI follows the physical project through a directory alias")
    declaration = project / ".zv.toml"
    original = declaration.read_text()
    stale = [ZV, "run", "--set", "demo", "--vars", "SAMPLE", "--", "/usr/bin/touch", "stale-launch"]
    with child(stale, cwd=project, env=env, stderr=subprocess.PIPE) as client:
        check(exchange(host) == b"awaiting-change", "Expected CLI approval")
        declaration.write_text(original + "[map]\nSAMPLE = 'OTHER'\n")
        check(exchange(host, b"allow-once") == b"allowed", "Mock approval failed")
        check(client.wait(timeout=10) != 0 and not (project / "stale-launch").exists(), "Stale command launched")
        check(not contains_marker(client.stdout.read() + client.stderr.read()), "Plaintext after project change")
    declaration.write_text(original)
    print("PASS project change during CLI approval prevents child launch")
    run = [ZV, "run", "--set", "demo", "--vars", "SAMPLE", "--redact", "--", "/usr/bin/printenv", "SAMPLE"]
    for _ in range(2):
        check(invoke(*run).strip() == b"[REDACTED:SAMPLE]", "Unexpected CLI delivery")
    print("PASS signed CLI delivery, reuse and redaction")

    declaration.write_text(original + 'vars = ["DIRECT", "PIPE_KEY", "UNSELECTED"]\n[map]\nUNSELECTED = "OTHER"\n')
    direction = "mock-\u202e-arg"
    pipe = invoke(ZV, "run", "--set", "mixed", "--file-var", "KEY_FILE=PIPE_KEY",
                  "--clean-env", "--redact", "--", "/bin/sh", "-c",
                  'test -z "${PIPE_KEY+x}${UNSELECTED+x}${OTHER+x}" || exit 1; '
                  'printf "%s" "$1"; /bin/cat "$KEY_FILE"', "mock", direction)
    check(pipe == direction.encode() + b"[REDACTED:PIPE_KEY]", "CLI argument changed or pipe delivery failed")
    print("PASS CLI preview escapes directional controls and the child receives the original argument")
    print("PASS file-only delivery excludes project variables and mappings")

    mixed = invoke(ZV, "run", "--set", "mixed", "--vars", "DIRECT", "--map", "DIRECT=TARGET",
                   "--file-var", "KEY_FILE=PIPE_KEY", "--clean-env", "--redact", "--", "/bin/sh", "-c",
                   'test -z "${DIRECT+x}${PIPE_KEY+x}${UNSELECTED+x}" || exit 1; '
                   'printf "%s|" "$TARGET"; /bin/cat "$KEY_FILE"')
    declaration.write_text(original)
    check(mixed == b"[REDACTED:DIRECT]|[REDACTED:PIPE_KEY]", "Mixed CLI delivery mismatch")
    print("PASS mapped environment and pipe delivery share one scoped approval")

    invoke(ZV, "run", "--set", "demo", "--ssh-key", "fixture", "--map", "SAMPLE=GIT_SSH_COMMAND",
           "--", "/usr/bin/git", "--version", denied=True)
    check(exchange(host, b"git-conflict") == b"rejected", "Git conflict reached approval")
    print("PASS scoped Git rejects whole-set destination conflicts before approval")

    for delivery in (["--vars", "SAMPLE", "--map", "SAMPLE=OTHER"],
                     ["--file-var", "SAMPLE_FILE=SAMPLE"], ["--vars", "SAMPLE", "--clean-env"]):
        invoke(ZV, "run", "--set", "demo", *delivery, "--redact", "--", "/usr/bin/true", denied=True)
    print("PASS CLI mappings, file pipes and clean environment require a fresh decision")

    # Keep the path and declaration identical but replace the directory itself.
    previous = project.with_name("original")
    project.rename(previous)
    project.mkdir()
    declaration.write_text(original)
    invoke(*run, denied=True)
    project.rename(project.with_name("replacement"))
    previous.rename(project)
    print("PASS replaced working directory cannot reuse CLI authorization")

    declaration.write_text(original + '[mcp.credentials]\ndemo = ["SAMPLE"]\nmixed = ["DIRECT"]\nmissing = ["MISSING"]\n')
    with mcp_client(project, {**env, "SAMPLE": "inherited", "REGION": "west"}) as call:
        check_tools(call)
        params = {"name": "list_credentials", "arguments": {"cwd": str(project)}}
        ambiguous = {"name": "list_credentials", "arguments": {"cwd": "/", "Cwd": str(project)}}
        check(call("invalid", "tools/call", ambiguous).get("isError"), "Ambiguous project started pairing")
        call("pair", "tools/call", params, wait=False)
        check(exchange(host) == b"awaiting-cancel", "Missing initial pairing prompt")
        backlog = call("backlog", "tools/call", params, wait=False)
        # Leave a reply larger than the macOS pipe buffer unread during cancellation.
        stalled = call("p" * (256 << 10), "ping", {}, wait=False)
        call(None, "notifications/cancelled", {"requestId": "pair"})
        check(exchange(host) == b"cancelled", "Pairing cancellation did not reach the host")
        check(stalled() == {}, "Lost pending ping after pairing cancellation")
        check(backlog().get("isError"), "Queued query reopened cancelled pairing")
        result = call(3, "tools/call", params)
        check(not result.get("isError"), "Project pairing failed")
        print("PASS cancelled first pairing survives blocked stdout and allows explicit retry")
        caps = json.loads(result["content"][0]["text"])
        check(caps == {"credentials": ["demo", "mixed"], "ssh_keys": ["fixture"]},
              "Unexpected MCP scope")
        ssh = {"cwd": str(project), "ssh_key": "fixture",
               "argv": ["/usr/bin/ssh", "-G", "-F", "/dev/null", "fixture.invalid"]}
        cancel = dict(ssh, argv=[*ssh["argv"][:-1], "cancel.invalid"])
        call("pending", "tools/call", {"name": "run", "arguments": cancel}, wait=False)
        check(exchange(host) == b"awaiting-cancel", "Missing pending SSH approval")
        queued = call("queued", "tools/call", params, wait=False)
        call(None, "notifications/cancelled", {"RequestId": "queued"})
        check(call("alive", "ping", {}) == {}, "MCP stalled during approval")
        call(None, "notifications/cancelled", {"requestId": "pending", "reason": "mock", "_meta": {}})
        check(exchange(host) == b"cancelled", "MCP cancellation did not reach the host")
        check(queued() == result, "Queued capability query lost the active pairing")
        print("PASS ambiguous project rejected before pairing and malformed cancellation ignored")
        print("PASS queued MCP capability query survives cancellation of a different request")
        result = call(4, "tools/call", {"name": "run", "arguments": ssh})
        check(not result.get("isError") and json.loads(result["content"][0]["text"]) ==
              {"exit_code": 0, "output_withheld": True}, "Scoped MCP command or output boundary failed")
        print("PASS MCP stdio handshake, pairing, capability scope and withheld command output")
        print("PASS MCP cancellation during SSH approval and retry on the same connection")
        for index, argv in enumerate([
            ["/bin/sh", "-c", 'echo "$SAMPLE" >&2; test "$REGION" = west && test "${#SAMPLE}" = 20'],
            ["/usr/bin/awk", 'BEGIN { print ENVIRON["SAMPLE"]; exit (length(ENVIRON["SAMPLE"]) != 20) }'],
        ]):
            args = {"cwd": str(project), "argv": argv, "credentials": ["demo"]}
            answer = call("execute-" + str(index), "tools/call", {"name": "run", "arguments": args})
            if answer.get("isError"):
                text = answer["content"][0]["text"]
                stage = json.loads(text).get("stage") if text.startswith("{") else None
                print("command", index, "failure stage", stage if stage in ("input", "directory", "project", "variables", "environment", "executable", "identity", "socket", "launch") else "unknown")
            check(tool_payload(answer) == {"exit_code": 0, "output_withheld": True},
                  "Unexpected MCP command result")
        print("PASS signed one-shot MCP variable injection, inheritance, override and hidden stdout/stderr")
        def execute(label, argv, credentials, **options):
            args = dict(cwd=str(project), credentials=credentials, argv=argv, **options)
            return tool_payload(call(label, "tools/call", {"name": "run", "arguments": args}))

        status = {"exit_code": 0, "output_withheld": True}
        both = ["demo", "mixed"]
        check(execute("combined", ["/bin/sh", "-c", 'test -n "$SAMPLE" && test -n "$DIRECT" && test -z "$UNSELECTED"'], both) == status,
              "Combined credential sets failed")
        check(execute("scoped", ["/usr/bin/git", "-c", 'alias.check=!test -S "$SSH_AUTH_SOCK" && test -n "$SAMPLE"', "check"],
                      ["demo"], ssh_key="fixture") == status, "Combined Git scope failed")
        print("PASS multiple sets and credential plus scoped Git agent")
        output_command = ["/bin/sh", "-c", 'printf "%s" "$SAMPLE"; printf "%s" "$DIRECT" >&2']
        check(execute("status", output_command, both) == status, "Output before one-time approval")
        check(execute("output", output_command, both) ==
              {"exit_code": 0, "output_withheld": False, "stdout": "[REDACTED:DIRECT]",
               "stderr": "[REDACTED:DIRECT]", "truncated": False}, "Output not redacted")
        print("PASS one-time redacted stdout and stderr")
        for label in ["grant", "reuse"]:
            check(execute(label, ["/usr/bin/true"], ["demo"]) == status, "MCP command grant failed")
        check(exchange(host, b"revoke-command") == b"command-revoked", "MCP grant revocation failed")
        check(execute("revoked", ["/usr/bin/true"], ["demo"]) == REFUSED, "Revoked command was reused")
        print("PASS exact session reuse and independent revocation")
        check(exchange(host, b"check-mcp") == b"verified", "MCP audit failed")
        pending = {"argv": ["/bin/sh", "-c", 'printf "%s" "$DIRECT"; touch running; sleep 15; touch late'],
                   "credentials": both, "cwd": str(project)}
        receive = call("in-flight", "tools/call", {"name": "run", "arguments": pending}, wait=False)
        deadline = time.monotonic() + 5
        while not (project / "running").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        check((project / "running").exists(), "Command never started")
        check(exchange(host, b"revoke") == b"revoked", "Revocation failed")
        check(tool_payload(receive()) == REFUSED and not (project / "late").exists(), "Late result after revocation")
        print("PASS revocation during output capture discards the pending response")
        invoke(*run, denied=True)
        check(call(5, "tools/call", params).get("isError"), "Revoked connection returned a result")
    with mcp_client(project, env) as call:
        check(call(2, "tools/call", params).get("isError"), "Restart reused revoked consent")
    verify_restart(project, host, bootstrap, env, params, caps)
    print("PASS revocation, interrupted approval, restart, fresh decision and audit continuity")


def verify_restart(project, host, bootstrap, env, params, caps):
    check(exchange(host, b"prepare-restart") == b"ready", "Host not ready for interrupted approval")
    with mcp_client(project, {**env, "REGION": "west", "SAMPLE": "inherited"}, clean=True) as call:
        command = {"argv": ["/bin/sh", "-c", 'test -z "${REGION+x}" && test "${#SAMPLE}" = 20'],
                   "credentials": ["demo"], "cwd": str(project)}
        result = call("clean", "tools/call", {"name": "run", "arguments": command})
        check(tool_payload(result) == {"exit_code": 0, "output_withheld": True}, "Clean environment failed")
        print("PASS signed clean environment omits inherited variables and injects approved credentials")
        before = call(2, "tools/call", params)
        check(not before.get("isError") and json.loads(before["content"][0]["text"]) == caps, "Missing live pairing")
        with restart_host(project, host, env, bootstrap) as restarted:
            refused = call(3, "tools/call", params, wait=False)
            check(exchange(restarted) == b"awaiting-pair", "Missing pairing prompt")
            queued = call("backlog", "tools/call", params, wait=False)
            check(call("barrier", "ping", {}) == {}, "Pairing blocked MCP input")
            restarted.stdin.write(b"deny\n")
            restarted.stdin.flush()
            check(refused().get("isError") and queued().get("isError"), "Refusal allowed access")

            check(exchange(restarted, b"retry") == b"retry", "Missing fresh refusal")
            print("PASS queued MCP tool cannot reopen a rejected pairing")
            check(call(4, "tools/call", params) == before, "MCP retry failed after new approval")
    print("PASS surviving MCP client requires fresh pairing after host restart and retries with a new ID")


@contextmanager
def restart_host(project, host, env, bootstrap):
    check(exchange(host, b"finish") == b"paired", "Pairing not active before exit")
    pending = [ZV, "run", "--set", "demo", "--vars", "SAMPLE", "--redact", "--",
               "/usr/bin/touch", "unexpected-execution"]
    with child(pending, cwd=project, env=env, stderr=subprocess.PIPE) as client:
        digest = exchange(host)
        check(host.wait(timeout=5) == 0, "Host did not exit")
        check(client.wait(timeout=5) != 0, "Pending request succeeded")
        check(not contains_marker(client.stdout.read() + client.stderr.read()), "Plaintext after disconnect")
    with resume_host(project, bootstrap, digest, "--resume") as restarted:
        yield restarted


@contextmanager
def resume_host(project, bootstrap, digest, mode):
    with child([HOST, mode], cwd=project) as restarted:
        check(exchange(restarted, bootstrap) == digest, "Audit changed across process restart")
        yield restarted
        check(exchange(restarted, b"verify") == b"verified", "New MCP connection not audited")
        check(restarted.wait(timeout=5) == 0, "Restarted host failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--mcp-sdk", dest="client", action="store_const",
                       const="sdk", default="stdio", help="Test with Python MCP SDK 2.x")
    modes.add_argument("--codex", dest="client", action="store_const", const="codex",
                       help="Test timeouts and interrupted turns with an isolated Codex app-server and local mock model")
    modes.add_argument("--bundled", nargs=2, metavar=("APP", "BUNDLE_ID"),
                        help="Test an existing regular app's helper without starting the mock host")
    modes.add_argument("--system-sleep", action="store_true",
                       help="Interactive signed workspace test. Manually sleep and wake the Mac after READY.")
    modes.add_argument("--review-window", action="store_true",
                       help="Show the temporary mock workspace for an interactive Access and Activity review.")
    args = parser.parse_args()
    if args.bundled:
        check_bundle(*args.bundled)
        raise SystemExit(0)
    conditions = "$(inherited) DEBUG ZV_ACCESS_ACCEPTANCE"
    if args.review_window:
        conditions += " ZV_WINDOW_REVIEW"
    subprocess.run(["xcodebuild", "-quiet", "-project", "macOS/ZeroVault.xcodeproj", "-scheme", "ZeroVault",
                    "-configuration", "Debug", "-destination", f"platform=macOS,arch={platform.machine()}", "-derivedDataPath", BUILD,
                    "ENABLE_TESTABILITY=YES", f"SWIFT_ACTIVE_COMPILATION_CONDITIONS={conditions}",
                    "build"], cwd=ROOT, check=True)
    subprocess.run([ROOT / "scripts/verify_signing.py", APP, "Y9L4G2WAGN"], check=True)
    subprocess.run(["python3", "-B", ROOT / "scripts/verify-bundled-cli.py", APP, "--acceptance"], check=True)
    with tempfile.TemporaryDirectory(prefix="zv-signed-", dir="/private/tmp") as folder:
        if args.client != "sdk" and not args.system_sleep and not args.review_window:
            if args.client == "stdio":
                with child([HOST, "--palette"], cwd=folder) as host:
                    bootstrap = f"{uuid.uuid4()}\n{uuid.uuid4()}".encode()
                    check(exchange(host, bootstrap) == b"palette-verified" and host.wait(timeout=5) == 0,
                          "Command palette selection changed after refresh")
                print("PASS signed command palette selection, insertion, removal, reappearance and reselection")
            run_fixture(Path(folder), args.client, "restart")
        run_fixture(Path(folder) / "panels", args.client, "panels", live_sleep=args.system_sleep, review=args.review_window)
        if args.client == "codex":
            run_fixture(Path(folder) / "turn-panels", "turn", "panels")
