.PHONY: check test api-e2e ui-vm-e2e run daemon ui generation perf format format-check packaging-check
format:
	cargo fmt --all
	npm exec prettier -- --write "web/**/*.{js,css,html}"

format-check:
	cargo fmt --all -- --check
	npm exec prettier -- --check "web/**/*.{js,css,html}"

check:
	$(MAKE) format-check
	$(MAKE) packaging-check
	cargo clippy --workspace --all-targets -- -D warnings
	node --check web/app.js

packaging-check:
	python3 tools/packaging_check.py

test:
	cargo test --workspace

ui-vm-e2e:
	tools/ui_vm_e2e.sh

api-e2e:
	cargo build -p homekhelperd
	python3 tools/api_e2e.py

run daemon:
	cargo run -p homekhelperd

generation:
	test -n "$(SIGNING_KEY)"
	cargo build --release -p homekhelperd
	cargo run -p corec -- build --signing-key "$(SIGNING_KEY)"

perf:
	cargo build --release -p homekhelperd
	python3 tools/perf_budget.py --enforce
