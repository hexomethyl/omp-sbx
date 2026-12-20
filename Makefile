GO ?= $(shell command -v go 2>/dev/null || echo $(HOME)/.local/go/bin/go)

.PHONY: build test e2e clean

# The CLI embeds the helper's SHA-256 and refuses any other installed helper.
build:
	$(GO) build -trimpath -o bin/omp-sbx-priv ./cmd/omp-sbx-priv
	$(GO) build -trimpath -ldflags "-X omp-sbx/internal/sbx.helperSHA256=$$(sha256sum bin/omp-sbx-priv | cut -d' ' -f1)" -o bin/omp-sbx ./cmd/omp-sbx

test:
	$(GO) vet ./...
	$(GO) test ./...

# Needs `omp-sbx setup`, built images, a stored provider key, and a terminal:
# omp-sbx prompts for the sudo password whenever sudo has no cached credential.
e2e: build
	$(GO) test -tags e2e -count=1 -v -timeout 60m ./e2e

clean:
	rm -rf bin
