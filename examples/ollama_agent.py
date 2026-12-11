"""Real local-model backend for each role; requires an Ollama server and model."""
import json
import os
import sys
from urllib.request import Request, urlopen

task = json.load(sys.stdin)
model = os.environ["OLLAMA_MODEL"]
url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
body = {"model": model, "prompt": json.dumps(task, ensure_ascii=False),
        "format": task["output_schema"], "stream": False,
        "options": {"temperature": 0}}
request = Request(url, data=json.dumps(body).encode(),
                  headers={"Content-Type": "application/json"})
with urlopen(request, timeout=300) as response:
    answer = json.load(response)
result = json.loads(answer["response"])
print(json.dumps(result))
