# engines/

The programs and model files the app runs on. Large, downloaded, and **not in git** (except the Redis settings).

| folder | what goes here |
|---|---|
| `models/` | `gemma-4-12B-it-Q8_0.gguf`, `google_gemma-4-E4B-it-Q4_K_M.gguf`, `nomic-embed-text-v1.5.f16.gguf` |
| `llama/` | `llama-server.exe` and all of its `.dll` files, together |
| `redis/` | Redis for Windows (`redis-server.exe`, `redis-cli.exe`) |

`run_all.bat` looks here first. A machine that still keeps these in the repository's top folder keeps working: the launcher falls back to it.
