"""Run apkfit as a module: ``python -m apkfit check app.apk --api 31``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
