"""Run any project module with the project folder on sys.path.

Some Windows Python installs ship a `python3xx._pth` file, which makes Python ignore
PYTHONPATH and the current folder. This launcher adds the project folder itself, so
`python launch.py ml.train_detector` works on every install.
"""
import os
import runpy
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python launch.py <module> [args...]")
    module = sys.argv[1]
    sys.argv = [module] + sys.argv[2:]
    runpy.run_module(module, run_name="__main__", alter_sys=True)
