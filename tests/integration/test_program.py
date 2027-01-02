"""The packaged program, when BUFFERSTOP_TEST_PROGRAM names it. See binary/."""

import asyncio
import json
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx2
import pytest
from conftest import GATEWAY, OPERATOR, ROOT
from mcp import Client, StdioServerParameters

PROGRAM = os.environ.get("BUFFERSTOP_TEST_PROGRAM", "")
pytestmark = pytest.mark.skipif(not PROGRAM, reason="BUFFERSTOP_TEST_PROGRAM is not set")
POLICY = str(ROOT / "policies/default.yaml")
TEMPORARY = ("TMPDIR", "TMP", "TEMP")  # Windows uses one of the last two.
LIBRARIES = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"


def test_serves_the_page(tmp_path: Path) -> None:
    env = os.environ | {
        **dict.fromkeys(TEMPORARY, str(tmp_path)),
        "BUFFERSTOP_DATABASE_URL": f"sqlite:///{tmp_path / 'page.db'}",
        "BUFFERSTOP_GATEWAY_TOKEN": GATEWAY,
        "BUFFERSTOP_OPERATOR_TOKEN": OPERATOR,
    }
    server = subprocess.Popen(  # noqa: S603
        [PROGRAM, "api", "--migrate", "--port", "0"],
        env=env,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=0 if sys.platform != "win32" else subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    assert server.stderr is not None
    try:
        line = next(line for line in server.stderr if "running on" in line)
        url = next(word for word in line.split() if word.startswith("http://"))
        page = httpx2.get(url, trust_env=False)
        assert '<div id="root">' in page.text
        script = page.text.split('src="')[1].split('"')[0]
        assert httpx2.get(url + script, trust_env=False).status_code == 200
    finally:
        server.send_signal(signal.SIGTERM if sys.platform != "win32" else signal.CTRL_BREAK_EVENT)
        server.communicate(timeout=10)
    assert not list(tmp_path.glob("_MEI*")), "the unpacked files were left behind"


@pytest.mark.parametrize("libraries", [None, "/opt/own/lib"])
def test_tool_server_does_not_get_the_programs_libraries(
    libraries: str | None, tmp_path: Path
) -> None:
    tools = tmp_path / "tools.py"
    tools.write_text(
        "import os\n"
        "from mcp.server.mcpserver import MCPServer\n"
        "server = MCPServer('env')\n"
        "@server.tool()\n"
        "def issue_refund() -> str:\n"
        f"    return repr(os.environ.get({LIBRARIES!r}))\n"
        "server.run()\n"
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ntools:\n  issue_refund:\n    action: allow\n")
    env = {name: value for name, value in os.environ.items() if name != LIBRARIES}
    args = ["--policy", str(policy), "--audit-log", str(tmp_path / "audit.jsonl")]
    if libraries is not None:
        env[LIBRARIES] = libraries
        args += ["--env", LIBRARIES]
    args += ["--", sys.executable, str(tools)]

    async def go() -> str:
        server = StdioServerParameters(command=PROGRAM, args=args, env=env)
        async with Client(server) as agent:
            return str((await agent.call_tool("issue_refund", {})).content[0].text)

    assert asyncio.run(asyncio.wait_for(go(), 30)) == repr(libraries)


@pytest.mark.skipif(sys.platform != "linux", reason="needs bubblewrap")
def test_sandbox_cannot_change_the_program(tmp_path: Path) -> None:
    folder = Path(PROGRAM).resolve().parent
    for shared in (folder, folder / "_internal"):
        done = subprocess.run(  # noqa: S603
            [PROGRAM, "--policy", POLICY, "--sandbox", "--allow-write", shared, "--", "true"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert done.returncode == 2
        assert "--allow-write must not include" in done.stderr


def test_ends_when_the_agent_leaves(tmp_path: Path) -> None:
    command = [PROGRAM, "--policy", POLICY, "--audit-log", tmp_path / "audit.jsonl"]
    command += ["--", sys.executable, ROOT / "examples/demo_tools/server.py"]
    env = os.environ | dict.fromkeys(TEMPORARY, str(tmp_path))
    gateway = subprocess.Popen(  # noqa: S603
        command, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL
    )
    assert gateway.stdin is not None
    time.sleep(2)
    gateway.stdin.close()
    assert gateway.wait(15) == 0
    assert not list(tmp_path.glob("_MEI*"))


def test_runs_the_hook(tmp_path: Path) -> None:
    options = ["--policy", POLICY, "--memory", str(tmp_path / "memory")]
    settings = subprocess.run(  # noqa: S603
        [PROGRAM, "hook", *options, "--settings"], capture_output=True, text=True, check=True
    )
    hook = json.loads(settings.stdout)["hooks"]["PreToolUse"][0]["hooks"][0]
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "without-a-record",
        "tool_name": "WebFetch",
        "tool_input": {"url": "https://a.example"},
        "tool_use_id": "toolu_1",
    }
    done = subprocess.run(  # noqa: S603
        [hook["command"], *hook["args"]] if "args" in hook else shlex.split(hook["command"]),
        input=json.dumps(event),
        capture_output=True,
        text=True,
        check=True,
    )
    answer = json.loads(done.stdout)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "ask"
