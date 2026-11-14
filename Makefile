.PHONY: lint format test serve

test: lint format
	uv run -m pytest --cov=basic_oauth2_server tests/ --cov-report=term-missing --cov-fail-under=95

lint:
	uv run ruff check --fix

format:
	uv run ruff format

serve:
	uv run -m basic_oauth2_server serve \
		 --port 8080 \
		 --host 127.0.0.1 \
		 --hs256-signing-secret dev=base64:c2lnbmtleQ==
