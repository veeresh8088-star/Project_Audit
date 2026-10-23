# -*- coding: utf-8 -*-
"""run_all.bat takes its settings from .env: every KEY=VALUE line in it, with
the script's own value for anything .env leaves out. LLM_HOSTS / EMBEDDING_HOST
there point the app at another engine's server (Kompact AI's, say), and
llama.cpp's own server for that job is then not started.

The behaviour tests run the real script (Windows only) in a folder of its own,
with everything that stops, installs or starts a process replaced by rem /
echo, and read what it would start and what the app would be given."""
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BAT = open(os.path.join(ROOT, "run_all.bat"), encoding="utf-8").read()
EXAMPLE = open(os.path.join(ROOT, ".env.example"), encoding="utf-8").read()
SETTINGS = ("LLM_HOSTS", "EMBEDDING_HOST", "MIN_CTX_PER_REQUEST", "LLM_NUM_CTX", "LLM_SLOTS", "LLM_THREADS",
            "EMBED_THREADS", "MODEL_FILE", "EMBED_FILE", "REDIS_PORT", "RESOURCE_GUARD_CRITICAL_PERCENT",
            "RESOURCE_GUARD_CRITICAL_FLOOR_GB", "RESOURCE_GUARD_WARN_PERCENT")
AUTO_FLAGS = tuple(k + "_AUTO" for k in ("LLM_SLOTS", "LLM_THREADS", "EMBED_THREADS", "MODEL_FILE", "EMBED_FILE",
                                         "LLM_NUM_CTX"))


def test_every_setting_is_written_in_the_example_with_its_value():
    """.env lists every value the machine runs with (none commented out), so the
    setup can be read off it; "auto" for what run_all.bat works out itself."""
    for key in SETTINGS:
        assert re.search(rf"^{key}=\S", EXAMPLE, re.M), key
    assert not re.search(r"^#[A-Z_]+=", EXAMPLE, re.M)
    for key in ("LLM_SLOTS", "LLM_THREADS", "EMBED_THREADS", "MODEL_FILE", "EMBED_FILE", "LLM_NUM_CTX"):
        assert re.search(rf"^{key}=auto$", EXAMPLE, re.M), key


def test_the_unused_ollama_settings_are_gone():
    for rel in ("run_all.bat", "run_all.sh", os.path.join("dev_only", "scripts", "launchers", "run_api_llamacpp.bat")):
        text = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        assert not re.search(r"OLLAMA_(KEEP_ALIVE|NUM_PARALLEL|MAX_LOADED_MODELS)", text), rel


def _stub(text):
    out = []
    for line in text.replace("\r\n", "\n").split("\n"):
        s = line.strip().lower()
        if s.startswith(("taskkill", "python -m pip", "timeout /t", "pause")) or "Stop-Process" in line or "'BUSY'" in line:
            line = "rem STUB"
        elif s.startswith("docker ps"):
            line = "cmd /c exit 1"
        elif re.match(r"^\s*start ", line, re.I):
            line = re.sub(r"^(\s*)start ", r"\1echo START ", line, flags=re.I)
        elif s.startswith("python -u -m uvicorn"):
            line = 'set > "%~dp0envdump.txt"'
        out.append(line)
    return "\r\n".join(out)


def _run(tmp_path, env_text):
    (tmp_path / "run_all.bat").write_bytes(_stub(BAT).encode("utf-8"))
    if env_text is not None:
        (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in SETTINGS + AUTO_FLAGS + ("POSTGRES_PASSWORD", "REDIS_URL")}
    p = subprocess.run(["cmd", "/c", str(tmp_path / "run_all.bat")], cwd=str(tmp_path), env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=240)
    out = p.stdout.decode("utf-8", "replace")
    dump = {}
    for line in (tmp_path / "envdump.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        k, _, v = line.partition("=")
        dump[k.upper()] = v
    return out, [l for l in out.splitlines() if l.startswith("START ")], dump


windows = pytest.mark.skipif(sys.platform != "win32", reason="run_all.bat runs on Windows")


@windows
def test_no_env_starts_both_llama_servers_as_before(tmp_path):
    out, starts, env = _run(tmp_path, None)
    assert any('"Llama LLM Server"' in s and "--port 11434" in s for s in starts)
    assert any('"Llama Embedding Server"' in s and "--port 11435" in s for s in starts)
    assert "LLM_HOSTS" not in env                                  # the app's own default: 11434
    assert (env["EMBEDDING_HOST"], env["REDIS_URL"], env["LLM_NUM_CTX"]) == (
        "http://127.0.0.1:11435", "redis://127.0.0.1:6380/0", "32768")
    assert (env["RESOURCE_GUARD_CRITICAL_PERCENT"], env["RESOURCE_GUARD_CRITICAL_FLOOR_GB"],
            env["RESOURCE_GUARD_WARN_PERCENT"]) == ("2", "0.5", "5")


@windows
def test_another_engine_in_env_is_used_and_llama_cpp_not_started(tmp_path):
    out, starts, env = _run(tmp_path, "# Kompact AI\nPOSTGRES_PASSWORD=pw=with=equals\n"
                                      "LLM_HOSTS=http://127.0.0.1:11436\nLLM_NUM_CTX=16384\n")
    assert env["LLM_HOSTS"] == "http://127.0.0.1:11436" and env["LLM_NUM_CTX"] == "16384"
    assert env["POSTGRES_PASSWORD"] == "pw=with=equals"
    assert not any('"Llama LLM Server"' in s for s in starts)      # its RAM is not held for nothing
    assert "llama.cpp's own LLM server is not started" in out
    assert any('"Llama Embedding Server"' in s for s in starts)    # embeddings still local


@windows
def test_overrides_from_env_reach_the_servers(tmp_path):
    (tmp_path / "engines" / "models").mkdir(parents=True)
    (tmp_path / "engines" / "models" / "custom.gguf").write_text("x")
    out, starts, env = _run(tmp_path, "MIN_CTX_PER_REQUEST=16384\nLLM_SLOTS=3\nLLM_THREADS=5\n"
                                      "MODEL_FILE=engines\\models\\custom.gguf\nREDIS_PORT=6399\n"
                                      "RESOURCE_GUARD_WARN_PERCENT=9\n#LLM_HOSTS=http://x:1\n")
    llm = next(s for s in starts if '"Llama LLM Server"' in s)
    assert "-np 3 " in llm and "-t 5 " in llm and "-c 49152 " in llm
    assert str(tmp_path / "engines" / "models" / "custom.gguf") in llm      # made a full path
    assert env["REDIS_URL"] == "redis://127.0.0.1:6399/0" and env["RESOURCE_GUARD_WARN_PERCENT"] == "9"
    assert "LLM_HOSTS" not in env                                  # a commented-out line sets nothing


@windows
def test_the_example_as_env_runs_exactly_as_no_env(tmp_path):
    """The values written in .env.example are the ones the script chooses with
    no .env at all: the same servers, started the same way, and the app given
    the same settings (LLM_HOSTS now named outright -- the address the app used
    by default)."""
    plain, example = tmp_path / "plain", tmp_path / "example"
    plain.mkdir()
    example.mkdir()
    _out0, starts0, env0 = _run(plain, None)
    out1, starts1, env1 = _run(example, EXAMPLE)
    norm = lambda xs, d: [x.replace(str(d), "<dir>") for x in xs]
    assert norm(starts1, example) == norm(starts0, plain)
    keys = set(SETTINGS) | {"REDIS_URL", "LLM_TOTAL_CTX"}
    pick = lambda env, d: {k: env[k].replace(str(d), "<dir>") for k in keys if k in env}
    assert {**pick(env0, plain), "LLM_HOSTS": "http://127.0.0.1:11434"} == pick(env1, example)
    # The settings in use are listed, with what each "auto" became.
    assert "[i] Settings in use" in out1
    assert re.search(r"LLM_SLOTS=\d+ \(auto\)", out1) and re.search(r"MODEL_FILE=.+\.gguf \(auto\)", out1)
    assert "LLM_HOSTS=http://127.0.0.1:11434" in out1 and "REDIS_PORT=6380" in out1


@windows
def test_a_number_instead_of_auto_is_used_and_not_marked_auto(tmp_path):
    out, starts, env = _run(tmp_path, EXAMPLE.replace("LLM_SLOTS=auto", "LLM_SLOTS=2"))
    assert "-np 2 " in next(s for s in starts if '"Llama LLM Server"' in s)
    assert re.search(r"^\s*LLM_SLOTS=2\s*$", out, re.M) and "LLM_SLOTS=2 (auto)" not in out


