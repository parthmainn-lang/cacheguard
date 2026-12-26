"""Read only the model setting, without executing shell code."""
import http.client
import json
import os
from pathlib import Path

SETTINGS = Path(__file__).resolve().parents[2] / ".env"


def model_name():
    if "CACHEGUARD_MODEL" in os.environ:
        return os.environ["CACHEGUARD_MODEL"].strip()
    if SETTINGS.is_file():
        for line in SETTINGS.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() == "CACHEGUARD_MODEL":
                return value.strip().strip("'\"")
    return ""


def ai_status():
    name = model_name()
    if not name:
        return "Local AI disabled. Set CACHEGUARD_MODEL in your shell or project .env."
    prefix = f"Local AI configured ({name}) · "
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=3)
    try:
        conn.request("GET", "/api/tags")
        response = conn.getresponse()
        if response.status != 200:
            return prefix + f"Ollama returned HTTP {response.status}."
        names = {model["name"] for model in json.load(response)["models"]}
    except PermissionError:
        return prefix + "Local connection blocked by system permissions."
    except OSError:
        return prefix + "Ollama unreachable. Check ollama serve."
    except (KeyError, ValueError, TypeError, http.client.HTTPException):
        return prefix + "Could not read Ollama model list."
    finally:
        conn.close()
    if name in names or name + ":latest" in names:
        return prefix + "Ollama reachable, model installed."
    return prefix + "Model missing. Check ollama list or pull the configured model."
