JUDECCA ?= ./judeccaFIR
RELEASE_URL := https://github.com/A2SIDE-LLC/Judecca-FIR/releases/download/v1.1.0/judeccaFIR-linux-x86_64

.PHONY: download-seed selfhost galaga test clean windows-bootstrap

download-seed:
	curl -fsSL "$(RELEASE_URL)" -o judeccaFIR
	chmod +x judeccaFIR
	./judeccaFIR --version

selfhost:
	$(JUDECCA) selfc build-standalone ./judeccaFIR.new \
		--self-dir compiler-self --driver-c runtime/selfhost_driver.c
	mv ./judeccaFIR.new ./judeccaFIR
	./judeccaFIR --version

galaga:
	$(JUDECCA) build examples/galaga.jds --with-stdlib --function main -o ./galaga

test:
	JUDECCA_BIN="$(JUDECCA)" bash tests/run_tests.sh

windows-bootstrap:
	JUDECCA="$(JUDECCA)" bash scripts/windows-bootstrap.sh

clean:
	rm -f ./galaga ./judeccaFIR.new
