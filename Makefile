PY := .venv/bin/python

.PHONY: all env reproduce verify clean

all: reproduce

env:
	uv venv -q .venv --python 3.13
	uv pip install -q --python .venv/bin/python -r requirements-lock.txt
	mkdir -p bin && curl -sSL -o bin/opa https://openpolicyagent.org/downloads/v1.23.3/opa_linux_amd64_static && chmod +x bin/opa

reproduce:
	$(PY) reproduce.py

verify:
	$(PY) reproduce.py --verify

clean:
	rm -rf .venv bin paper/generated
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
