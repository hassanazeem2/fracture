.PHONY: run test reset

PY ?= python3

run:
	PYTHONPATH=src $(PY) -m fracture

test:
	PYTHONPATH=src $(PY) -m unittest discover -s tests -v

reset:
	rm -rf .fracture artifacts
