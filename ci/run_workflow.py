"""Runs one job of a GitHub Actions workflow file on another cloud (Codemagic, Azure Pipelines).

The workflow in .github/workflows stays the only description of a build; this file lets the other clouds follow it, so
no build step is written twice. This is an installed copy: `Cloud-Build.py install`
puts it in a repository as ci/run_workflow.py. Do not edit it there.

Environment: CLOUD_WORKFLOW (file name, required), CLOUD_JOB (job id; default: the first job that needs no other job
and runs on this system), CLOUD_RUN_BASE (added to the platform's own build number to make github.run_number).
Every actions/upload-artifact becomes cloud-artifacts/<name>.zip. Anything it does not understand stops the build.
A job with strategy.matrix runs once per value, one after another on this machine, each in its own copy of the source
(CLOUD_MATRIX and CLOUD_OUT are set by this file for those runs).
"""
import glob
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path.cwd()
OUT = Path(os.environ.get("CLOUD_OUT") or ROOT / "cloud-artifacts")


def fail(text):
    print("run_workflow: " + text, flush=True)
    sys.exit(1)


def this_system():
    return {"darwin": "mac", "win32": "windows"}.get(sys.platform, "linux")


def system_of(runs_on):
    label = " ".join(runs_on) if isinstance(runs_on, list) else str(runs_on)
    if re.search(r"macos|xcode", label):
        return "mac"
    return "windows" if "windows" in label else "linux"


def pick_job(jobs, wanted=None):
    if wanted:
        if wanted not in jobs:
            fail(f"no job named {wanted}; jobs: {', '.join(jobs)}")
        return wanted
    for name, job in jobs.items():
        if not job.get("needs") and system_of(job.get("runs-on", "")) == this_system():
            return name
    fail(f"no independent job for {this_system()}")


def context(env):
    ref = env.get("CLOUD_REF") or "refs/heads/" + (env.get("CM_BRANCH") or "main")
    base = int(env.get("CLOUD_RUN_BASE") or 0)
    own = int(env.get("PROJECT_BUILD_NUMBER") or env.get("BUILD_BUILDID") or 0)
    return {"github.run_number": str(base + own), "github.ref": ref, "github.workspace": str(ROOT),
            "github.repository": env.get("CLOUD_REPO", ""), "github.event_name": "workflow_dispatch",
            "github.sha": env.get("CM_COMMIT") or env.get("BUILD_SOURCEVERSION", ""),
            "github.ref_name": ref.split("/", 2)[-1], "runner.temp": env["RUNNER_TEMP"]}


def matrix_of(job):
    """strategy.matrix as GitHub expands it: every combination, less `exclude`, plus `include`; [] without a matrix."""
    matrix = (job.get("strategy") or {}).get("matrix")
    if matrix is None:
        return []
    if not isinstance(matrix, dict) or not all(isinstance(v, list) for v in matrix.values()):
        fail("unsupported matrix: only written lists are read")
    if "matrix." in str(job.get("runs-on")):
        fail("unsupported matrix: runs-on changes with it, and one build has one system")
    axes = {k: v for k, v in matrix.items() if k not in ("include", "exclude")}
    base = [dict(zip(axes, c)) for c in itertools.product(*axes.values())] if axes else []
    base = [c for c in base if not any(all(k in c and c[k] == v for k, v in x.items())
                                       for x in matrix.get("exclude", []))]
    runs, added = [dict(c) for c in base], []
    for extra in matrix.get("include", []):
        fits = [r for c, r in zip(base, runs) if all(c[k] == v for k, v in extra.items() if k in c)]
        for r in fits:
            r.update(extra)
        if not fits:
            added.append(dict(extra))
    if not runs + added:
        fail("the matrix is empty")
    return runs + added


def matrix_context(run, runs):
    """matrix.<key> for one run; a key only other runs have is empty, as on GitHub."""
    def text(v):
        return "" if v is None else str(v).lower() if isinstance(v, bool) else str(v)
    return {f"matrix.{k}": text(run.get(k)) for r in runs for k in r}


def run_matrix(name, job, runs):
    """One run per value. GitHub gives each a fresh machine; here each gets its own copy of the source."""
    fail_fast = (job.get("strategy") or {}).get("fail-fast", True)
    if not isinstance(fail_fast, bool):
        fail("unsupported fail-fast: " + str(fail_fast))
    results = []
    for run in runs:
        title = ", ".join(f"{k}={v}" for k, v in run.items())
        if fail_fast and any(code for _, code in results):
            print(f"\n=== Matrix {title} (skipped: an earlier one failed)", flush=True)
            continue
        print(f"\n=== Matrix {title}", flush=True)
        temp = Path(tempfile.mkdtemp(prefix="matrix-"))
        shutil.copytree(ROOT, temp / "source", symlinks=True,
                        ignore=lambda d, _: ["cloud-artifacts"] if Path(d) == ROOT else [])
        if this_system() == "mac":                              # a simulator left booted cannot be booted again
            subprocess.run(["xcrun", "simctl", "shutdown", "all"], check=False)
        env = {**os.environ, "CLOUD_JOB": name, "CLOUD_MATRIX": json.dumps(run), "CLOUD_OUT": str(OUT)}
        code = subprocess.run([sys.executable, str(Path(__file__).resolve())], cwd=temp / "source", env=env).returncode
        results.append((title, code))
        shutil.rmtree(temp, ignore_errors=True)
    print("\n=== Matrix result: " + "; ".join(f"{t} {'FAILED' if c else 'passed'}" for t, c in results), flush=True)
    return 1 if any(c for _, c in results) else 0


def value(expr, ctx, env):
    expr = expr.strip()
    if "||" in expr:                                            # a || 'default'
        return next((v for v in [value(t, ctx, env) for t in expr.split("||")] if v), "")
    if m := re.fullmatch(r"'([^']*)'", expr):
        return m[1]
    if expr.startswith("inputs."):                              # not passed to the other clouds: the default is used
        return ""
    if expr.startswith("env."):
        return env.get(expr[4:], "")
    if expr in ctx:
        return ctx[expr]
    fail("unsupported expression: ${{ " + expr + " }}")


def fill(text, ctx, env):
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: value(m[1], ctx, env), str(text), flags=re.S)


def condition(text, ctx, env, failed):
    """The few conditions the owner's workflows use, joined by && or ||."""
    text = str(text).strip()
    text = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", text, flags=re.S).strip()
    if "||" in text:
        return any([condition(t, ctx, env, failed) for t in text.split("||")])
    if "&&" in text:
        return all([condition(t, ctx, env, failed) for t in text.split("&&")])
    if text in ("always()", "!cancelled()"):
        return True
    if text == "failure()":
        return failed
    if text == "success()":
        return not failed
    if m := re.fullmatch(r"startsWith\(([\w.-]+),\s*'([^']*)'\)", text):
        return value(m[1], ctx, env).startswith(m[2])
    if m := re.fullmatch(r"([\w.-]+)\s*(==|!=)\s*'([^']*)'", text):
        return (value(m[1], ctx, env) == m[3]) == (m[2] == "==")
    fail("unsupported condition: " + text)


def should_run(step, ctx, env, failed):
    cond = step.get("if")
    if cond is None:
        return not failed
    ok = condition(cond, ctx, env, failed)
    return ok and (not failed or re.search(r"always\(\)|failure\(\)|cancelled\(\)", str(cond)) is not None)


def read_env_file(path, env):
    """GITHUB_ENV: NAME=value lines and NAME<<EOF blocks."""
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("", encoding="utf-8")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if m := re.match(r"^(\w+)<<(.+)$", line):
            block = []
            while i < len(lines) and lines[i] != m[2]:
                block.append(lines[i])
                i += 1
            i += 1
            env[m[1]] = "\n".join(block)
        elif "=" in line:
            name, _, val = line.partition("=")
            env[name] = val


def upload(opts, ctx, env):
    name = fill(opts.get("name", "artifact"), ctx, env)
    found = []                                                  # (file, base folder) pairs
    for raw in fill(opts.get("path", ""), ctx, env).splitlines():
        raw = os.path.expanduser(raw.strip())
        if not raw:
            continue
        if raw.startswith("!"):
            fail("upload-artifact exclusions are not supported: " + raw)
        full = raw if os.path.isabs(raw) else str(ROOT / raw)
        for hit in sorted(glob.glob(full, recursive=True)):
            p = Path(hit)
            if p.is_dir():
                found += [(f, p) for f in sorted(p.rglob("*")) if f.is_file()]
            elif p.is_file():
                found.append((p, p.parent))
    if not found:
        text = f"no files for artifact {name}"
        if opts.get("if-no-files-found", "warn") == "error":
            print("run_workflow: " + text)
            return False
        print("warning: " + text)
        return True
    if os.environ.get("CLOUD_MATRIX") and (OUT / f"{name}.zip").exists():
        print(f"run_workflow: another matrix run already made the artifact {name}; put the matrix value in its name")
        return False
    OUT.mkdir(exist_ok=True)
    seen = set()
    with zipfile.ZipFile(OUT / f"{name}.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for f, base in found:
            rel = f.relative_to(base).as_posix()
            if rel not in seen:
                seen.add(rel)
                z.write(f, rel)
    print(f"artifact {name}: {len(seen)} files")
    return True


def setup_python(opts, env):
    version = str(opts.get("python-version", "3.12"))
    windows = this_system() == "windows"
    exe = None if windows else shutil.which(f"python{version}", path=env["PATH"])
    if not exe and this_system() == "mac":
        subprocess.run(["brew", "install", f"python@{version}"], check=True, env=env)
        prefix = subprocess.run(["brew", "--prefix", f"python@{version}"], check=True, env=env, capture_output=True,
                                text=True).stdout.strip()
        exe = f"{prefix}/bin/python{version}"
    venv = Path(env["RUNNER_TEMP"]) / "python"
    subprocess.run([exe or sys.executable, "-m", "venv", str(venv)], check=True, env=env)
    env["PATH"] = str(venv / ("Scripts" if windows else "bin")) + os.pathsep + env["PATH"]
    return True


def needs_rust(job):
    return any(re.search(r"\b(cargo|rustc|rustup)\b", s.get("run", "")) for s in job["steps"])


def setup_rust(env):
    """GitHub's machines carry Rust; Codemagic's do not (2026-12-21)."""
    env["PATH"] = str(Path.home() / ".cargo" / "bin") + os.pathsep + env["PATH"]
    if shutil.which("cargo", path=env["PATH"]):
        return
    print("\n=== Rust is missing on this machine: installing it", flush=True)
    subprocess.run(["bash", "-c", "set -o pipefail; curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path"],
                   check=True, env=env)


def run_uses(step, ctx, env):
    action = step["uses"].split("@")[0]
    opts = step.get("with") or {}
    if action in ("actions/checkout", "actions/cache"):         # the platform has already checked the source out
        return True
    if action == "actions/upload-artifact":
        return upload(opts, ctx, env)
    if action == "actions/setup-python":
        return setup_python(opts, env)
    fail("unsupported action: " + step["uses"])


def run_script(script, shell, cwd, env):
    shell = shell or ("pwsh" if this_system() == "windows" else "bash")
    suffix = ".ps1" if shell in ("pwsh", "powershell") else ".sh"
    fd, name = tempfile.mkstemp(suffix=suffix, dir=env["RUNNER_TEMP"])
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        if suffix == ".ps1":
            f.write("$ErrorActionPreference = 'stop'\n" + script
                    + "\nif (Test-Path variable:LASTEXITCODE) { exit $LASTEXITCODE }\n")
        else:
            f.write(script)
    if suffix == ".ps1":
        cmd = [shell, "-NoProfile", "-File", name]
    elif shell == "bash":
        cmd = [shutil.which("bash", path=env["PATH"]) or "bash", "-e", name]
    else:
        fail("unsupported shell: " + shell)
    return subprocess.run(cmd, cwd=cwd, env=env).returncode == 0


def main():
    import yaml
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    env = dict(os.environ)
    name = env.get("CLOUD_WORKFLOW", "").strip()
    path = ROOT / ".github" / "workflows" / name
    if not name or not path.is_file():
        fail(f"no workflow {path}; set CLOUD_WORKFLOW")
    flow = yaml.safe_load(path.read_text(encoding="utf-8"))
    job_name = pick_job(flow["jobs"], env.get("CLOUD_JOB", "").strip())
    job = flow["jobs"][job_name]
    runs = matrix_of(job)
    if runs and not env.get("CLOUD_MATRIX"):
        sys.exit(run_matrix(job_name, job, runs))
    temp = Path(tempfile.mkdtemp(prefix="runner-"))
    env.update(RUNNER_TEMP=str(temp), GITHUB_WORKSPACE=str(ROOT), CI="true")
    files = {k: temp / k.lower() for k in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
    for key, f in files.items():
        f.write_text("", encoding="utf-8")
        env[key] = str(f)
    ctx = context(env)
    if runs:
        ctx.update(matrix_context(json.loads(env["CLOUD_MATRIX"]), runs))
    env.update(GITHUB_RUN_NUMBER=ctx["github.run_number"], GITHUB_REF=ctx["github.ref"], GITHUB_SHA=ctx["github.sha"],
               GITHUB_REPOSITORY=ctx["github.repository"], GITHUB_REF_NAME=ctx["github.ref_name"])
    for block in (flow.get("env"), job.get("env")):
        env.update({k: fill(v, ctx, env) for k, v in (block or {}).items()})
    defaults = {**((flow.get("defaults") or {}).get("run") or {}), **((job.get("defaults") or {}).get("run") or {})}
    if this_system() != "windows" and needs_rust(job):
        setup_rust(env)
    failed = False
    for i, step in enumerate(job["steps"], 1):
        title = step.get("name") or step.get("uses") or step["run"].strip().splitlines()[0]
        if not should_run(step, ctx, env, failed):
            print(f"\n=== {i}. {title} (skipped)", flush=True)
            continue
        print(f"\n=== {i}. {title}", flush=True)
        step_env = {**env, **{k: fill(v, ctx, env) for k, v in (step.get("env") or {}).items()}}
        if "uses" in step:
            ok = run_uses(step, ctx, env)
        else:
            cwd = ROOT / fill(step.get("working-directory") or defaults.get("working-directory") or ".", ctx, env)
            ok = run_script(fill(step["run"], ctx, step_env), step.get("shell") or defaults.get("shell"), cwd, step_env)
        read_env_file(files["GITHUB_ENV"], env)
        for extra in files["GITHUB_PATH"].read_text(encoding="utf-8").splitlines():
            if extra.strip():
                env["PATH"] = extra.strip() + os.pathsep + env["PATH"]
        files["GITHUB_PATH"].write_text("", encoding="utf-8")
        if not ok:
            print(f"=== step {i} FAILED: {title}", flush=True)
            failed = failed or not step.get("continue-on-error")
    summary = files["GITHUB_STEP_SUMMARY"].read_text(encoding="utf-8")
    if summary:
        print("\n=== Summary\n" + summary)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
