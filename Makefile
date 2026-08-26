.PHONY: check test run daemon ui generation perf format format-check
format:
	cargo fmt --all
	npm exec prettier -- --write "web/**/*.{js,css,html}"

format-check:
	cargo fmt --all -- --check
	npm exec prettier -- --check "web/**/*.{js,css,html}"

check:
	$(MAKE) format-check
	cargo clippy --workspace --all-targets -- -D warnings
	node --check web/app.js

test:
	cargo test --workspace

run daemon:
	cargo run -p homekhelperd

generation:
	cargo run -p corec -- build

perf:
	cargo build --release -p homekhelperd
	python3 tools/perf_budget.py --enforce
