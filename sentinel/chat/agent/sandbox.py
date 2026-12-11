"""Run model-written Python without giving it the machine.

This is real isolation, not a filter on the code: the program runs in fresh Linux namespaces (user, mount, network, pid)
inside a throw-away root that holds only a read-only view of /usr and one writable scratch directory. So it
  * has NO network (an empty network namespace),
  * cannot see the host's files: no home directory, no .env, no /etc, no /proc of the server (it sees a tmpfs root),
  * cannot see or signal other processes (own pid namespace), and is killed with its whole process group on timeout,
  * is limited in CPU time, address space, written file size and open files, and its output is read up to a cap.

It needs Linux and unprivileged user namespaces. A plain Linux host usually has them; Docker's default seccomp profile does
NOT allow them (run the container with a profile that permits `unshare`, e.g. `--security-opt seccomp=unconfined`, only if you
accept that trade), and a bare Windows or macOS host does not have them at all. When the probe fails the tool is reported
unavailable and nothing runs: there is NO fallback to running unsandboxed.
"""
from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

_SCRIPT = r"""
set -e
ROOT="$1"
mount -t tmpfs tmpfs "$ROOT" -o size=32m,mode=755
mkdir -p "$ROOT/usr" "$ROOT/work"
mount --rbind /usr "$ROOT/usr"
mount -o remount,bind,ro "$ROOT/usr" 2>/dev/null || true
for d in lib lib64 bin sbin; do [ -e "/$d" ] && ln -s "usr/$d" "$ROOT/$d" 2>/dev/null || true; done
cp "$2" "$ROOT/work/main.py"
ulimit -t "$3"; ulimit -v "$4"; ulimit -f 4096; ulimit -n 64; ulimit -u "$5" 2>/dev/null || true
exec chroot "$ROOT" /usr/bin/env -i PATH=/usr/bin:/bin PYTHONIOENCODING=utf-8 HOME=/work /usr/bin/python3 -I -S /work/main.py
"""

_probe: bool | None = None


class SandboxUnavailable(RuntimeError):
    pass


def available() -> bool:
    """True when the namespace sandbox works on this host (probed once)."""
    global _probe
    if _probe is None:
        _probe = False
        if platform.system() == "Linux" and shutil.which("unshare") and shutil.which("chroot") and os.path.exists("/usr/bin/python3"):
            try:
                r = subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "--net", "--pid", "--fork", "true"],
                                   capture_output=True, timeout=10)
                _probe = r.returncode == 0
            except Exception:                                    # noqa: BLE001
                _probe = False
    return _probe


def _drain(stream, cap: int, sink: list[bytes], flag: list[bool]) -> None:
    """Read a pipe to EOF, keep the first `cap` bytes: a chatty program is not allowed to fill the server's memory."""
    kept = 0
    for chunk in iter(lambda: stream.read(8192), b""):
        if kept < cap:
            sink.append(chunk[: cap - kept])
            kept += len(chunk[: cap - kept])
        if kept >= cap:
            flag[0] = True


def _proc_count() -> int:
    try:
        uid = os.getuid()
        return sum(1 for p in os.listdir("/proc") if p.isdigit() and os.stat(f"/proc/{p}").st_uid == uid)
    except Exception:                                            # noqa: BLE001
        return 256


def run_python(code: str, *, timeout: float = 5.0, memory_mb: int = 256, out_cap: int = 10_000, max_code: int = 20_000) -> dict:
    """Execute `code` in the sandbox. Returns {stdout, stderr, exit_code, timed_out, truncated}."""
    if not available():
        raise SandboxUnavailable("Python execution needs Linux with unprivileged user namespaces (see sentinel/chat/agent/sandbox.py for what it needs); it is not available on this host.")
    if len(code) > max_code:
        raise ValueError("the program is too long")
    with tempfile.TemporaryDirectory(prefix="dida-sbx-") as tmp:
        main = os.path.join(tmp, "main.py")
        script = os.path.join(tmp, "setup.sh")
        root = os.path.join(tmp, "root")
        os.mkdir(root)
        with open(main, "w", encoding="utf-8") as f:
            f.write(code)
        with open(script, "w", encoding="utf-8") as f:
            f.write(_SCRIPT)
        cmd = ["unshare", "--user", "--map-root-user", "--mount", "--net", "--pid", "--fork", "--kill-child",
               "bash", script, root, main, str(int(timeout) + 1), str(int(memory_mb) * 1024), str(_proc_count() + 64)]
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True, cwd=tmp, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        out, err, flag = [], [], [False]
        threads = [threading.Thread(target=_drain, args=(p.stdout, out_cap, out, flag), daemon=True),
                   threading.Thread(target=_drain, args=(p.stderr, out_cap // 2, err, flag), daemon=True)]
        for t in threads:
            t.start()
        timed_out = False
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)                  # the whole group, also after a normal exit: nothing lingers
            except (ProcessLookupError, PermissionError):
                pass
            p.wait()
        for t in threads:
            t.join(timeout=2)
        return {"stdout": b"".join(out).decode("utf-8", "replace"), "stderr": b"".join(err).decode("utf-8", "replace"),
                "exit_code": None if timed_out else p.returncode, "timed_out": timed_out, "truncated": flag[0]}
