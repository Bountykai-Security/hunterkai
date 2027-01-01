import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.post("/workspace/lint")
def lint_workspace(path: str, fix: bool = False):
    options = ["--fix"] if fix else []
    completed = subprocess.run(["ruff", "check", *options, "--", path], cwd="/srv/workspace", capture_output=True, text=True, check=False)
    return {"passed": completed.returncode == 0}
