.PHONY: check test run daemon ui generation perf
check:
	cargo fmt --all -- --check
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
