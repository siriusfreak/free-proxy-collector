# free-proxy-collector. The one-shot command (res.json) and the service (serve).
#
#   make build                 bin/free-proxy-collector
#   make test                  vet, tests, gofmt
#   make scan                  the open-source scan (tools/oss-scan.sh)
#   make docker                build both image targets locally, no push
#   make image TAG=<tag>       build for linux/amd64 and push to $(REGISTRY) (static, no browser)
#   make image-full TAG=<tag>  the same with Chromium, for the captcha collectors: <image>:<tag>-full
#   make run-local             the service on 127.0.0.1:18080 (API) and :13128 (gateway)
#
# REGISTRY is where `make image` pushes: make image REGISTRY=registry.example.com TAG=1.0.0,
# or REGISTRY := ... in local.mk (not in git) next to this file.

-include local.mk
REGISTRY ?= registry.example.com
IMAGE    ?= $(REGISTRY)/free-proxy-collector
PLATFORM ?= linux/amd64
BIN      := bin/free-proxy-collector

# run-local
LOCAL_DIR            ?= .local
LOCAL_LISTEN         ?= 127.0.0.1:18080
LOCAL_GATEWAY        ?= 127.0.0.1:13128
LOCAL_MAX_CANDIDATES ?= 2500

.PHONY: build test scan docker image image-full run-local clean

build:
	CGO_ENABLED=0 go build -trimpath -o $(BIN) ./cmd

test:
	go vet ./...
	go test -race ./...
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt wants to rewrite:"; echo "$$out"; exit 1; fi

scan:
	tools/oss-scan.sh

docker:
	docker buildx build --platform $(PLATFORM) --target static -t free-proxy-collector:dev --load .
	docker buildx build --platform $(PLATFORM) --target full -t free-proxy-collector:dev-full --load .

# A tag is a deploy (a manifest that pins it with IfNotPresent): "latest"
# would make a node run whatever it pulled last.
image:
	@if [ -z "$(TAG)" ]; then echo "TAG is required: make image TAG=<tag>"; exit 1; fi
	@if [ "$(REGISTRY)" = "registry.example.com" ]; then echo "REGISTRY is the example: make image REGISTRY=<your registry> TAG=<tag>"; exit 1; fi
	@if [ "$(TAG)" = "latest" ]; then echo "TAG=latest is refused: pin a tag of its own"; exit 1; fi
	docker buildx build --platform $(PLATFORM) --target static -t $(IMAGE):$(TAG) --push .
	@echo "pushed $(IMAGE):$(TAG); check its digest in the registry before you deploy it"

# The image with Chromium. Its tag ends in -full, so that the two never
# share one.
image-full:
	@if [ -z "$(TAG)" ]; then echo "TAG is required: make image-full TAG=<tag>"; exit 1; fi
	@if [ "$(REGISTRY)" = "registry.example.com" ]; then echo "REGISTRY is the example: make image-full REGISTRY=<your registry> TAG=<tag>"; exit 1; fi
	@if [ "$(TAG)" = "latest" ]; then echo "TAG=latest is refused: pin a tag of its own"; exit 1; fi
	docker buildx build --platform $(PLATFORM) --target full -t $(IMAGE):$(TAG)-full --push .
	@echo "pushed $(IMAGE):$(TAG)-full; check its digest in the registry before you deploy it"

run-local: build
	@mkdir -p $(LOCAL_DIR)
	FPC_LISTEN=$(LOCAL_LISTEN) \
	FPC_GATEWAY_LISTEN=$(LOCAL_GATEWAY) \
	FPC_STATE_FILE=$(LOCAL_DIR)/state.json \
	FPC_MAX_CANDIDATES=$(LOCAL_MAX_CANDIDATES) \
	FPC_LOG_FORMAT=console \
	./$(BIN) serve

clean:
	rm -rf bin
