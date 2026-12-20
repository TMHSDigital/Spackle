import shlex
import subprocess


def run_tool(tool, src, dst):
    cmd = "{} {} {}".format(tool, shlex.quote(src), dst)
    return subprocess.run(cmd, shell=True, check=True, capture_output=True)
