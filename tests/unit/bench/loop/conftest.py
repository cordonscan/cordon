"""The loop's tests share kits with the tests of `bench/cdi` (the census, the distiller's facts): this puts that folder
on the path, as it is for the tests in it."""

import sys

from support import ROOT

sys.path.insert(0, str(ROOT / "tests" / "unit" / "bench" / "cdi"))
