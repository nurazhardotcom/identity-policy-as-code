LISP ?= sbcl
export LISP
.PHONY: all test build smoke verify deps clean version
all: test build
test:
	./scripts/test.sh
build:
	$(LISP) --no-userinit --script lisp/build.lisp
smoke: build
	./scripts/verify.sh
verify: test smoke
deps:
	./scripts/deps.sh
version:
	@cat VERSION
clean:
	rm -rf bin .ci-smoke
