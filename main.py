"""
SENTINEL — Entry Point

Starts the unified FastAPI server on port 8080.
Serves the proxy, WebSocket and REST API; the site and console are the Next.js app in web/.
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GPU_VENV = ROOT / ".venv-gpu"


def _gpu_python() -> Path | None:
    """The project's GPU venv interpreter, when it exists and is not the one running now. Started from another Python
    (on the dev PC the system one has a CPU-only torch), every local model runs on the CPU and the local injection
    judge, which needs CUDA, is switched off. Machines without .venv-gpu (the Mac) are left alone."""
    for exe in (GPU_VENV / "Scripts" / "python.exe", GPU_VENV / "bin" / "python"):
        if exe.exists():
            return None if Path(sys.prefix).resolve() == GPU_VENV.resolve() else exe
    return None


if __name__ == "__main__" and (_gpu := _gpu_python()) is not None:
    print(f"main.py: restarting under {_gpu} (the GPU venv)", flush=True)
    _child = subprocess.Popen([str(_gpu), str(ROOT / "main.py"), *sys.argv[1:]])
    while True:
        try:
            sys.exit(_child.wait())
        except KeyboardInterrupt:
            pass  # the child got the same Ctrl+C and shuts the server down itself

import uvicorn
from sentinel.config import HOST, PORT

if __name__ == "__main__":
    # The real server loads its models in the background at startup (sentinel/app.py
    # _warm_models). Opt-in here, so tests and imports never start that thread.
    os.environ.setdefault("DIDA_WARMUP", "1")
    uvicorn.run(
        "sentinel.app:app",
        host=HOST,
        port=PORT,
        reload=False,
        log_level="info",
    )
