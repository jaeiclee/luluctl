PYTHON ?= python3
export CLANG_MODULE_CACHE_PATH := $(CURDIR)/build/cache
.PHONY: all test bundle install start stop
all: luluctl

luluctl: $(wildcard src/*.py)
	$(PYTHON) -m zipapp src -p '/usr/bin/env python3' -o $@

test: luluctl
	$(PYTHON) -B -m unittest discover -s tests -v

build/launcher: macos/main.swift macos/Review.swift
	mkdir -p build
	swiftc $^ -o $@

build/AppIcon.icns: macos/icon.swift
	mkdir -p build/AppIcon.iconset
	swift $<
	iconutil -c icns build/AppIcon.iconset

bundle: luluctl build/launcher build/AppIcon.icns
	$(PYTHON) macos/package.py build

install: bundle
	$(PYTHON) macos/package.py install

start stop:
	$(PYTHON) macos/package.py $@
