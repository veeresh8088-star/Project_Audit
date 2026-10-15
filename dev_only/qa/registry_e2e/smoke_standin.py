# -*- coding: utf-8 -*-
"""release.sh's smoke-test step, for the stand-in app (the real one is
release/bundle/image_smoke_test.py). Runs inside the image like it."""
import os

for name in ("docker-compose.registry.yml", "update.sh", "setup_registry.sh"):
    assert os.path.isfile(os.path.join("/deploy", name)), name
print("stand-in smoke test passed")
