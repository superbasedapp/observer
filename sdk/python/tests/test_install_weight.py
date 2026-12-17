"""The no-bloat gate (sdk/contract/collector-cases.json, install_weight;
docs/plans/plane-a-sdk-buildout/contracts/collectors.md section 7).

The core is installed alone, fresh, into a new venv. Every dependency name must
be on the allowed list, the count may not pass the measured count, and the
installed size may not pass the ceiling. The apm add-on is installed into a
second venv: the names it adds must be on its own list, and it must resolve the
same opentelemetry-sdk as the core alone.

It needs the package index. Without a network it skips with a message; a
resolution that fails for any other reason fails the test."""

import json
import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
CASES = os.path.join(PKG, "..", "contract", "collector-cases.json")

# Distributions a venv brings by itself, and the SDK.
NOT_COUNTED = {"pip", "setuptools", "wheel", "superbased-sdk"}

# pip's words for "the index could not be reached".
OFFLINE = re.compile(
    r"NewConnectionError|Max retries exceeded|ProxyError|ConnectTimeout|ReadTimeout|"
    r"Temporary failure in name resolution|Name or service not known|Network is unreachable|"
    r"No matching distribution found for hatchling|SSLError|getaddrinfo failed",
    re.I,
)

# Run inside the venv: each installed distribution's name, version and the
# bytes of its RECORD files on disk (no __pycache__, no .pyc).
MEASURE = r"""
import json, os
from importlib import metadata
out = {}
for d in metadata.distributions():
    name = (d.metadata["Name"] or "").lower().replace("_", "-").replace(".", "-")
    size = 0
    for f in d.files or ():
        p = str(f)
        if "__pycache__" in p or p.endswith(".pyc"):
            continue
        try:
            size += os.path.getsize(str(d.locate_file(f)))
        except OSError:
            pass
    out[name] = {"version": d.version, "bytes": size}
print(json.dumps(out))
"""


def _rules():
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)["install_weight"]["python"]


def _copy(dst):
    """A copy of the package as pip would see it from a checkout."""
    shutil.copytree(
        PKG,
        dst,
        ignore=shutil.ignore_patterns("tests", "examples", "__pycache__", "*.pyc", ".mypy_cache", "*.egg-info", "build", "dist"),
    )
    return dst


def _python(venv):
    win = os.path.join(venv, "Scripts", "python.exe")
    return win if os.path.exists(win) else os.path.join(venv, "bin", "python")


def _install(tmp, name, spec):
    """A fresh venv with ``spec`` installed; returns {name: {version, bytes}}."""
    venv = str(tmp / name)
    subprocess.run([sys.executable, "-m", "venv", venv], check=True, capture_output=True, timeout=300)
    py = _python(venv)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_TARGET", "PYTHONPATH"))}
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    out = subprocess.run([py, "-m", "pip", "install", "--quiet", spec], capture_output=True, text=True, env=env, timeout=900)
    if out.returncode != 0:
        text = out.stdout + out.stderr
        if OFFLINE.search(text):
            pytest.skip("the install-weight gate needs the package index; pip could not reach it:\n" + text[-800:])
        raise AssertionError("pip install %s failed:\n%s" % (spec, text[-4000:]))
    measured = subprocess.run([py, "-c", MEASURE], check=True, capture_output=True, text=True, timeout=120)
    return json.loads(measured.stdout)


@pytest.fixture(scope="module")
def installs(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("weight")
    src = _copy(str(tmp / "sdk-python"))
    core = _install(tmp, "core", src)
    apm = _install(tmp, "apm", src + "[apm]")
    return core, apm


def _deps(dists):
    return {n: d for n, d in dists.items() if n not in NOT_COUNTED}


def test_core_dependencies_are_on_the_list_and_within_the_baseline(installs):
    rules = _rules()
    deps = _deps(installs[0])
    size = sum(d["bytes"] for d in deps.values())
    report = "%d names, %d bytes (max %d names, %d bytes): %s" % (len(deps), size, rules["max_count"], rules["max_bytes"], sorted(deps))
    unknown = sorted(set(deps) - set(rules["allowed"]))
    assert not unknown, "the core pulled in a dependency that is not on the allowed list: %s\n%s" % (unknown, report)
    assert len(deps) <= rules["max_count"], "the core grew a dependency\n" + report
    assert size <= rules["max_bytes"], "the core's installed size passed the ceiling\n" + report


def test_the_addon_adds_only_its_own_names_and_keeps_the_core_train(installs):
    rules = _rules()
    core, apm = installs
    extra = sorted(set(_deps(apm)) - set(_deps(core)))
    unknown = sorted(set(extra) - set(rules["addon_allowed"]))
    assert not unknown, "superbased-sdk[apm] pulled in a name that is not on addon_allowed: %s (it added %s)" % (unknown, extra)
    assert apm["opentelemetry-sdk"]["version"] == core["opentelemetry-sdk"]["version"], (
        "superbased-sdk[apm] moved opentelemetry-sdk from %s to %s" % (core["opentelemetry-sdk"]["version"], apm["opentelemetry-sdk"]["version"])
    )
    if sys.version_info >= (3, 10):
        assert "opentelemetry-instrumentation-system-metrics" in extra and "psutil" in extra, extra
    else:
        assert extra == [], "the add-on needs Python 3.10; on 3.9 the extra installs nothing (%s)" % extra
