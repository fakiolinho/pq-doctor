IMAGE ?= fakiolinho/pq-doctor-extension
VERSION ?= $(shell sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -1)
TAG ?= $(VERSION)

.PHONY: fetch build validate install update share push

fetch:
	./scripts/fetch-binaries.sh $(VERSION)

build: fetch
	docker build --tag=$(IMAGE):$(TAG) .

validate: build
	docker extension validate $(IMAGE):$(TAG)

install: build
	docker extension install $(IMAGE):$(TAG)

update: build
	docker extension update $(IMAGE):$(TAG)

share:
	docker extension share $(IMAGE):$(TAG)

push: fetch
	docker buildx build --push --platform=linux/amd64,linux/arm64 --tag=$(IMAGE):$(TAG) .
