# -*- coding: utf-8 -*-
"""The compiled image's build-time check can import the app, and leaves nothing.

Dockerfile.app's app-1 stage imports the compiled application to prove the
compile works. Two faults sat behind the Nuitka failure that stopped every
compiled build before it reached them:

  * the check runs as root, whose Python does not look in /home/appuser/.local,
    where the --user packages were copied -- the import stopped at
    "No module named 'bs4'";
  * importing the app with no database writes data/.jwt_secret and a SQLite
    database with a seeded admin into the working directory. That was /app, so
    both went into the image, and Docker fills a new app_data volume from it.
"""
import io
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _read(*parts):
    return io.open(os.path.join(ROOT, *parts), encoding="utf-8").read()


def _compiled_check():
    """The app-1 stage's RUN instruction, continuation lines joined."""
    lines = _read("release", "docker", "Dockerfile.app").splitlines()
    i = next(n for n in range(lines.index("FROM base AS app-1"), len(lines))
             if lines[n].startswith("RUN "))
    run = [lines[i]]
    while lines[i].endswith("\\"):
        i += 1
        run.append(lines[i])
    return "\n".join(run)


def test_the_check_still_imports_the_compiled_app():
    assert "import src.backend.main" in _compiled_check()


def test_the_check_looks_where_the_packages_were_copied():
    assert "COPY --from=builder /root/.local /home/appuser/.local" in _read("release", "docker", "Dockerfile.app")
    assert "PYTHONUSERBASE=/home/appuser/.local" in _compiled_check()


def test_the_check_runs_in_a_scratch_folder_it_removes():
    run = _compiled_check()
    assert run.index("cd /tmp/compiled-check") < run.index("python -c")
    assert run.endswith("rm -rf /tmp/compiled-check")


def test_the_image_check_fails_an_image_with_data_in_it():
    src = _read("release", "bundle", "image_smoke_test.py")
    # read before the application is imported, which writes there
    assert src.index("SHIPPED_DATA = ") < src.index("import src")
    assert "assert not SHIPPED_DATA" in src
