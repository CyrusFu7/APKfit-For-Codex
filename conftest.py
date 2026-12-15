"""Make ``apkfit`` importable in tests without installing the package.

(This is only for the local/CI test run; ``pip install -e .`` also works.)
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "tests"))
