---
title: "LLM Reconnaissance"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [llm, reconnaissance, concept]
---

LLM reconnaissance identifies the model servers, proxies and registries behind an application. AI serving frameworks listen on well-known default ports that are rarely changed, so a targeted scan finds services that a scan of the usual web ports misses.

## Default Ports

| Service | Port(s) | Notes |
|---------|---------|-------|
| **Ollama** | 11434 | Local LLM runner, OpenAI-compatible API, **no auth by default** |
| **TorchServe** | 8080, 8081, 8082 | Inference, management, metrics. No longer maintained, so no more security patches. Late releases enforce a token by default, older ones don't |
| **Triton** (NVIDIA) | 8000, 8001, 8002 | HTTP, gRPC, metrics |
| **TF Serving** | 8500, 8501 | TensorFlow gRPC + REST |
| **MLflow** | 5000 | Model registry & experiment tracker |
| **vLLM** | 8000 | High-throughput LLM serving. `/health` answers without a key even when `--api-key` is set |
| **Jupyter** | 8888 | Often deployed unauthenticated alongside AI infra |

Targeted scan:
```bash
nmap -sV -p 5000,8000,8001,8002,8080,8081,8082,8500,8501,8888,11434 <TARGET>
```

Nmap's signature database doesn't cover most AI frameworks: Ollama shows as `unknown`, and MLflow as `upnp?` in Nmap 7.94 or `Uvicorn` with newer signatures. Confirm with direct queries:
```bash
curl -s http://<TARGET>:11434/        # "Ollama is running"
curl -si http://<TARGET>:5000/ | grep -i server  # "Server: uvicorn" (MLflow)
```

## Fingerprinting via HTTP Headers

| Header | Identifies |
|--------|-----------|
| `Server: torchserve` | TorchServe |
| `Server: uvicorn` | vLLM, MLflow, or custom-wrapped models |
| `x-litellm-version` | LiteLLM proxy, with its exact version. `x-litellm-model-api-base` can also give away the backend URL |
| `x-request-id` | Weak hint only. OpenAI's own API sends it, and vLLM adds it (random UUID in hex) only when started with `--enable-request-id-headers` |

## Model Listing Endpoints

Many frameworks expose these **unauthenticated**:
```bash
curl -s http://<TARGET>:11434/api/tags      # Ollama native
curl -s http://<TARGET>:11434/v1/models     # OpenAI-compatible
```

Standard chat endpoint (OpenAI-compatible):
```
POST /v1/chat/completions
```

## Ollama Unauthenticated API

Ollama exposes its full API without authentication by default:

| Endpoint | Method | Reveals |
|----------|--------|---------|
| `/api/tags` | GET | All models on the server |
| `/api/ps` | GET | Running models + memory usage |
| `/api/show` | POST | Full model config **including system prompt** |

```bash
curl -s -X POST http://<TARGET>:11434/api/show \
  -H "Content-Type: application/json" \
  -d '{"model": "llama3:8b"}'
```

![Three requests to an open Ollama port lead from the banner to the model list to the system prompt](../../Attachments/figures/ollama-api-to-system-prompt.svg)

The `system` field contains the system prompt stored with the model, so the hidden instructions can be read without sending a chat message.

## MLflow Unauthenticated API

MLflow has no authentication by default and exposes the history of experiments and models:

```bash
# List experiments
curl -s -X POST http://<TARGET>:5000/api/2.0/mlflow/experiments/search \
  -H "Content-Type: application/json" -d '{"max_results": 100}'

# List registered models
curl -s http://<TARGET>:5000/api/2.0/mlflow/registered-models/search

# Get model versions with filesystem paths
curl -s http://<TARGET>:5000/api/2.0/mlflow/model-versions/search
```

**Host header filter:** recent MLflow (tested on 3.19.0) answers only when the `Host` header is localhost or a private address. Anything else gets `403 Invalid Host header - possible DNS rebinding attack detected`. This is protection against DNS rebinding, not authentication, so set the header yourself:

```bash
curl -s -H "Host: localhost:5000" http://<TARGET>:5000/api/2.0/mlflow/registered-models/search
```

The `source` field reveals file system paths on the server, which are useful together with path traversal vulnerabilities in older versions:
- **CVE-2023-6909** — path traversal in artifact retrieval → arbitrary file read (before 2.9.2, CVSS v3 7.5)
- **CVE-2023-1177** — path traversal in tracking server → unauthenticated arbitrary file read (before 2.2.1, CVSS v3 9.3)

## Shodan Dorks

```
"ollama" port:11434
http.title:"MLflow" port:5000
"uvicorn" port:8000
```

Plain words search only the banner (`data`), which for HTTP is the response header block, so URL paths such as `/v1/chat/completions` won't match there. Properties like the page title need a filter. `"uvicorn" port:8000` finds vLLM candidates and plenty of other Python apps, so confirm each one with a direct query, and only on hosts that are in scope.

## Related Notes

- [[System Prompt Extraction]] — extracting hidden instructions
- [[LLM Prompt Injection]] — exploiting the model
- [[LLM Scanning Tools]] — automated vulnerability scanning

## References

- Based on: TryHackMe, [*LLM Pentesting*](https://tryhackme.com/room/llmpentesting)
- [Ollama API documentation](https://github.com/ollama/ollama/blob/main/docs/api.md)
- [TorchServe: maintenance notice and token authorization](https://github.com/pytorch/serve)
- [CVE-2023-6909 record](https://cveawg.mitre.org/api/cve/CVE-2023-6909)
- [CVE-2023-1177 record](https://cveawg.mitre.org/api/cve/CVE-2023-1177)
- [Red Hat AI Inference: vLLM server arguments (default port, request ID header)](https://docs.redhat.com/en/documentation/red_hat_ai_inference/3.4/html-single/vllm_server_arguments/index)
- [Cisco: Detecting Exposed LLM Servers, a Shodan case study on Ollama](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama)
- [Shodan: Search Query Fundamentals](https://help.shodan.io/the-basics/search-query-fundamentals)
