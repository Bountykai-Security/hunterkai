import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.post("/workspace/lint")
def lint_workspace(path: str, linter: str = "ruff", fix: bool = False):
    options = ["--fix"] if fix else []
    completed = subprocess.run([linter, "check", *options, "--", path], cwd="/srv/workspace", capture_output=True, text=True, check=False)
    return {"passed": completed.returncode == 0}
