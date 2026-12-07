CC     ?= cc
CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror
BUILD  := build

.PHONY: all c-tool test demo clean

all: c-tool

$(BUILD):
	mkdir -p $(BUILD)

c-tool: $(BUILD)/resctrl-leak-scan

$(BUILD)/resctrl-leak-scan: c/resctrl_leak_scan.c | $(BUILD)
	$(CC) $(CFLAGS) c/resctrl_leak_scan.c -o $@

demo:
	python3 -m resctrl_audit --demo --html $(BUILD)/resctrl-audit-report.html
	python3 -m resctrl_audit --demo --summary-md

test: c-tool
	python3 -m unittest discover -s tests -v
	./$(BUILD)/resctrl-leak-scan --demo --json > $(BUILD)/c_demo.json
	@grep -q '"read_only": true' $(BUILD)/c_demo.json
	@grep -q '"verdict": "PARTIAL_LEAK"' $(BUILD)/c_demo.json
	@grep -q '"l3_cdp": false' $(BUILD)/c_demo.json
	@./$(BUILD)/resctrl-leak-scan --demo --fail-on-leak > /dev/null; test $$? -eq 1
	@./$(BUILD)/resctrl-leak-scan --resctrl-root /nonexistent --fail-on-leak > /dev/null; test $$? -eq 2
	@echo "PASS: all Python and C11 resctrl-audit checks passed!"

clean:
	rm -rf $(BUILD)
