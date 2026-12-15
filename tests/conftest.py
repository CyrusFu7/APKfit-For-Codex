"""Paths to real APKs used as fixtures.

These are apkfit's own author's earlier builds, kept under
``~/workspace/your_files/``.  Tests that need them skip gracefully
when a file is absent (for example on CI), so the suite still passes
there -- the synthetic AXML tests cover the parser on their own.
"""

from __future__ import annotations

import os

YOUR_FILES = os.path.expanduser("~/workspace/your_files")

MUSICSQUARE = os.path.join(YOUR_FILES, "musicsquare", "MusicSquare-1.0.apk")
PODS_V1 = os.path.join(YOUR_FILES, "airpods-manager", "pods-manager-v1.0.apk")
PODS_V1_1 = os.path.join(YOUR_FILES, "airpods-manager", "pods-manager-v1.1.apk")
YUNGET = os.path.join(YOUR_FILES, "yunget", "YunGet-2.7.44-arm64-v8a.apk")
MICROG = os.path.join(
    YOUR_FILES, "microg-ui", "microg-gmscore-hw-ui-v0.3.17.apk"
)
