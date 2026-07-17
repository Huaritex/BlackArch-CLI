# Makefile de blackarch-cli.
#
# Targets principales:
#   make build    compila el binario ./blackarch-cli
#   make test     corre la suite de tests
#   make lint     corre golangci-lint (requiere tenerlo instalado)
#   make install  instala el binario con go install
#   make clean    borra el binario local

BINARY := blackarch-cli

.PHONY: all build test lint install clean

all: build

build:
	go build -o $(BINARY) .

test:
	go test ./...

lint:
	@command -v golangci-lint >/dev/null 2>&1 || { \
		echo "golangci-lint no está instalado."; \
		echo "Instalalo con:"; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest"; \
		exit 1; \
	}
	golangci-lint run

install:
	go install .

clean:
	rm -f $(BINARY)
