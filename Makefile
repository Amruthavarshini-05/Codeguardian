.PHONY: install test lint kb eval eval-prs scan up down deploy
install:      ## local dev environment
	python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt && pre-commit install
test:         ## unit, tool, agent, workflow, integration and security tests
	pytest
lint:
	ruff check . && gitleaks detect --no-git --config .gitleaks.toml --source . || true
kb:           ## build the local knowledge index (add --azure to push to Azure AI Search)
	python -m rag.ingest --local && python -m rag.evaluate_retrieval
eval:         ## precision / recall / F1 on the seeded repository
	python -m evaluation.evaluate --label baseline
eval-prs:     ## approve/block accuracy on the 10-PR test set
	python -m evaluation.evaluate_prs
scan:         ## one full scan, single process
	python -m services.orchestrator.cli scan evaluation/seeded_repo
up:
	docker compose up --build -d
down:
	docker compose down
deploy:       ## Azure: resources + images + container apps
	bash infra/deploy.sh
