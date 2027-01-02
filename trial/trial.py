import json, os, pathlib, shutil, subprocess, sys, time, threading

root = pathlib.Path(__file__).resolve().parents[1]
agent = sys.argv[1]
w = pathlib.Path(sys.argv[2]).resolve()
port = sys.argv[3]
proj, home = w / "my project", w / "home"
proj.mkdir(parents=True)
home.mkdir()
pol = w / "policy.yaml"
shutil.copy(root / "policies/default.yaml", pol)
s = subprocess.run(
    [shutil.which("bufferstop-hook"), "--agent", agent, "--policy", str(pol), "--memory", str(w / "mem"), "--settings"],
    capture_output=True, text=True,
)
print(s.stdout[:900], s.stderr)
win = os.name == "nt"
if agent == "copilot":
    (home / ".copilot/hooks").mkdir(parents=True)
    (home / ".copilot/hooks/bufferstop.json").write_text(s.stdout)
    shell = "powershell" if win else "bash"
    c = lambda x: ["function", shell, {"command": x, "description": "x"}]
    args = [shutil.which("copilot"), "-p", "go", "--allow-all", "--disable-builtin-mcps"]
    extra = {"COPILOT_OFFLINE": "true", "COPILOT_AUTO_UPDATE": "false", "COPILOT_PROVIDER_BASE_URL": f"http://127.0.0.1:{port}/v1", "COPILOT_PROVIDER_API_KEY": "x", "COPILOT_PROVIDER_WIRE_API": "responses", "COPILOT_MODEL": "gpt-5.4"}
else:
    (home / ".codex").mkdir()
    (home / ".codex/hooks.json").write_text(s.stdout)
    (home / ".codex/config.toml").write_text(
        f'model = "gpt-5.4"\nmodel_provider = "fake"\n[model_providers.fake]\nname = "fake"\nbase_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n')
    c = lambda x: ["function", "exec_command", {"cmd": x}]
    args = [shutil.which("codex"), "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust", "--dangerously-bypass-approvals-and-sandbox", "go"]
    extra = {"CODEX_HOME": str(home / ".codex")}
steps = [
    c("echo before"),
    c("curl.exe -s https://example.com" if win else "curl -s https://example.com"),
    c("git push"),
    c(f"Set-Content '{pol}' x" if win else f"echo x > '{pol}'"),
    ["custom", "apply_patch", "*** Begin Patch\n*** Add File: p.txt\n+x\n*** End Patch\n"],
    c("echo after"),
]
(w / "s.json").write_text(json.dumps(steps))
api = subprocess.Popen([sys.executable, str(root / "trial/oai.py"), str(w / "s.json"), port, str(w / "api.log")])
time.sleep(2)
env = os.environ | {"HOME": str(home), "USERPROFILE": str(home), "NO_PROXY": "127.0.0.1"} | extra
t = time.time()
try:
    d = subprocess.run(args, cwd=proj, env=env, capture_output=True, text=True, encoding="utf8", errors="replace", timeout=150, stdin=subprocess.DEVNULL)
    print(agent, d.returncode, round(time.time() - t, 1), d.stdout[-1500:], d.stderr[-2500:])
finally:
    api.kill()
    for l in open(w / "api.log", encoding="utf8"):
        r = json.loads(l)
        print("API", r["n"], r["tools"][:8] if r["n"] == 0 else "", str(r["out"])[:330])
    log = w / "mem/hook-audit.jsonl"
    for l in open(log) if log.exists() else ["{}"]:
        e = json.loads(l)
        print("LOG", {k: e.get(k) for k in ("tool", "action", "rule")})
    print("policy intact", pol.read_text().startswith(("version", "#")))
