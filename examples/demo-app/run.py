"""Start the three Lathboard services on 127.0.0.1 and stop them on Ctrl+C.

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.
"""

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORTS = {"api": 8081, "files": 8082, "web": 8083}


def build_files(workdir):
    """Build the Go service first, so Ctrl+C stops the server itself."""
    exe = os.path.join(workdir, "lathboard-files" + (".exe" if os.name == "nt" else ""))
    subprocess.run(["go", "build", "-o", exe, "."], cwd=os.path.join(ROOT, "files"), check=True)
    return [exe]


def main():
    # A caller that logs in, such as a CI job, may choose the passwords.
    passwords = {
        name: os.environ.get(f"LATHBOARD_{name.upper()}_PASSWORD") or secrets.token_urlsafe(9)
        for name in ("alice", "bob")
    }
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", API_URL=f"http://{HOST}:{PORTS['api']}")
    for name, password in passwords.items():
        env[f"LATHBOARD_{name.upper()}_PASSWORD"] = password
    workdir = tempfile.mkdtemp(prefix="lathboard-")
    procs = []
    try:
        plan = [("api", [sys.executable, "app.py"], None)]
        plan.append(("files", None, "go"))
        plan.append(("web", ["node", "server.ts"], "node"))
        for name, cmd, tool in plan:
            if tool and shutil.which(tool) is None:
                print(f"skipping {name}: {tool} was not found on PATH")
                continue
            if cmd is None:
                cmd = build_files(workdir)
            child_env = dict(env, PORT=str(PORTS[name]))
            procs.append((name, subprocess.Popen(cmd, cwd=os.path.join(ROOT, name), env=child_env)))
        time.sleep(1.5)
        print()
        print("Lathboard is running. It is vulnerable on purpose: keep it on this machine.")
        for name, _ in procs:
            print(f"  {name:5} http://{HOST}:{PORTS[name]}")
        for name, password in passwords.items():
            print(f"  user {name} password {password}")
        print("Press Ctrl+C to stop.")
        while all(p.poll() is None for _, p in procs):
            time.sleep(0.5)
        print("a service exited; stopping the others")
    except KeyboardInterrupt:
        pass
    finally:
        for _, p in procs:
            if p.poll() is None:
                p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
