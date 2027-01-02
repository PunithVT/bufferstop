import subprocess
import sys


def test_the_hook_starts_without_the_web_client() -> None:
    """It starts twice per tool call, so whatever it loads is a delay that a person feels."""
    code = "import sys, bufferstop.agent.hook; print('httpx2' in sys.modules)"
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "False"
