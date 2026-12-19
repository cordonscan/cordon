#!/bin/sh
# The scanner as the extension would find it, run from a source tree: CORDON_SCANNER_SRC names its `src` folder.
# Compiled files go to a cache folder so each start costs what an installed scanner costs, not a recompile.
export PYTHONPATH="${CORDON_SCANNER_SRC:?name the scanner src folder}"
export PYTHONPYCACHEPREFIX="${CORDON_PYCACHE:-/tmp/cordon-pyc}"
exec python3 -m cordon_scanner "$@"
