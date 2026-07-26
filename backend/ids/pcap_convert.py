"""
PCAP -> Flow CSV Conversion (Java CICFlowMeter)

Wraps the official CICFlowMeter Java tool (built from source, with the
jNetPcap dependency fixed and Npcap installed, per the project's validated
setup) via subprocess, instead of the pip `cicflowmeter` package. This is
what makes PCAP upload work reliably on Windows.

Configuration is resolved in this order (first match wins):

    1. CICFLOWMETER_JAVA_BIN — direct path to the executable/script,
       for builds whose layout differs from bin/cfm(.bat|.sh).

    2. CICFLOWMETER_JAVA_HOME — path to the root of the built
       CICFlowMeter distribution (the folder containing bin/cfm.bat or
       bin/cfm.sh), set as an environment variable before starting the
       backend.

    3. tools/CICFlowMeter/ at the project root — auto-detected with no
       configuration at all. Drop your built distribution here (so it
       contains tools/CICFlowMeter/bin/cfm.bat) and PCAP upload just
       works after a fresh clone.

Two more env vars are available for edge cases:

    CICFLOWMETER_JAVA_CWD
        Directory to launch the process from. Some CICFlowMeter builds'
        launcher scripts (and the native pcap library they load) depend on
        relative paths that only resolve correctly from a specific working
        directory — usually wherever you'd `cd` to before running the tool
        by hand. Defaults to the folder containing the script/executable
        (i.e. cfm_bin's parent), which is correct for most standard builds,
        but override this if your manual, working invocation is run from
        somewhere else (e.g. the distribution root instead of bin/).

    CICFLOWMETER_EXTRA_PATH
        Optional extra directory (or several, separated with the OS path
        separator — ';' on Windows, ':' on Linux/Mac) to prepend to PATH
        for the subprocess. On Windows, C:\\Windows\\System32\\Npcap and
        C:\\Program Files\\Npcap are already auto-detected and prepended
        if present, so this is only needed if Npcap (or an equivalent
        native pcap library) lives somewhere non-standard.

Invocation follows the official CICFlowMeter CLI convention:

    cfm <input pcap file or folder> <output folder>

which writes `<original_filename>_Flow.csv` into the output folder
(e.g. "capture.pcap" -> "capture.pcap_Flow.csv") — the same convention
already assumed by the project's original pcap_feature_adapter.py /
test_pcap_adapter.py.

*** If your validated command differs from this (different flags, a
    plain .jar invocation, etc.), tell me the exact command you run and
    I'll adjust this module to match. ***
"""

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional


class PcapConversionError(Exception):
    """Raised when a PCAP file cannot be converted to flow CSV."""
    pass


def _resolve_cicflowmeter_bin() -> Optional[Path]:
    """
    Resolves the CICFlowMeter executable/script to run, based on
    environment configuration. Returns None if not configured / not found.
    """
    explicit_bin = os.environ.get("CICFLOWMETER_JAVA_BIN")
    if explicit_bin:
        p = Path(explicit_bin)
        return p if p.exists() else None

    home = os.environ.get("CICFLOWMETER_JAVA_HOME")
    if home:
        home_path = Path(home)
        script_name = "cfm.bat" if platform.system() == "Windows" else "cfm.sh"
        candidate = home_path / "bin" / script_name
        if candidate.exists():
            return candidate
        # Some builds ship the unix script without extension, or as `cfm`
        alt = home_path / "bin" / "cfm"
        if alt.exists():
            return alt

    # Fall back to a bundled CICFlowMeter inside the project.
    # Expected layout:
    #
    # project_root/
    # ├── backend/
    # ├── frontend/
    # └── tools/
    #     └── CICFlowMeter/
    #         └── bin/
    #             ├── cfm.bat
    #             └── cfm.sh
    #
    project_root = Path(__file__).resolve().parents[2]
    bundled_home = project_root / "tools" / "CICFlowMeter"

    script_name = "cfm.bat" if platform.system() == "Windows" else "cfm.sh"

    candidate = bundled_home / "bin" / script_name
    if candidate.exists():
        return candidate

    alt = bundled_home / "bin" / "cfm"
    if alt.exists():
        return alt
    return None


def cicflowmeter_available() -> bool:
    return _resolve_cicflowmeter_bin() is not None


def _default_windows_native_lib_paths() -> list:
    """
    Well-known locations for Npcap's native DLLs (wpcap.dll / Packet.dll).
    A fresh Windows process launched by a Python/uvicorn service does not
    always inherit the same PATH as an interactive shell where Npcap's
    installer added itself — this is the #1 cause of
    java.lang.UnsatisfiedLinkError from jnetpcap on Windows. Auto-prepend
    these if they exist, so it works out of the box without requiring
    CICFLOWMETER_EXTRA_PATH to be set manually.
    """
    candidates = [
        r"C:\Windows\System32\Npcap",
        r"C:\Program Files\Npcap",
    ]
    return [c for c in candidates if os.path.isdir(c)]


def _build_subprocess_env() -> dict:
    """
    Explicitly inherits the backend process's full environment (PATH,
    JAVA_HOME, etc.) rather than relying on subprocess's implicit default,
    then prepends (in priority order):
      1. CICFLOWMETER_EXTRA_PATH, if set (highest priority — explicit wins)
      2. well-known Npcap install directories, on Windows, if present
    so the native pcap library can be found even if it's not already on
    PATH for whatever account/session is running the backend.
    """
    env = os.environ.copy()

    prepend_dirs = []

    extra_path = os.environ.get("CICFLOWMETER_EXTRA_PATH")
    if extra_path:
        prepend_dirs.extend(extra_path.split(os.pathsep))

    if platform.system() == "Windows":
        prepend_dirs.extend(_default_windows_native_lib_paths())

    if prepend_dirs:
        env["PATH"] = os.pathsep.join(prepend_dirs) + os.pathsep + env.get("PATH", "")

    return env


def _resolve_cwd(cfm_bin: Path) -> Path:
    override = os.environ.get("CICFLOWMETER_JAVA_CWD")
    if override:
        return Path(override)
    return cfm_bin.parent


def convert_pcap_to_csv(pcap_path: Path, timeout: int = 300) -> Path:
    """
    Converts a single PCAP file into a flow CSV using the Java CICFlowMeter
    build configured via CICFLOWMETER_JAVA_HOME / CICFLOWMETER_JAVA_BIN.

    CICFlowMeter's CLI processes a folder (not always a single file
    directly), so — consistent with how the project's own test data was
    produced — the file is staged into its own temp input folder and the
    tool is pointed at that folder plus a temp output folder.

    Returns the path to the generated CSV (caller is responsible for
    cleanup of the parent temp directory).
    """
    project_root = Path(__file__).resolve().parents[2]
    bundled_home = project_root / "tools" / "CICFlowMeter"

    cfm_bin = _resolve_cicflowmeter_bin()
    if cfm_bin is None:
        raise PcapConversionError(
            "The Java CICFlowMeter tool is not configured on this server. "
            f"Either drop your built CICFlowMeter distribution into {bundled_home} "
            "(so it contains bin/cfm.bat or bin/cfm.sh — no config needed), or "
            "set the CICFLOWMETER_JAVA_HOME environment variable to point at it "
            "elsewhere. Flow CSV upload works either way, with no dependency on this."
        )

    pcap_path = Path(pcap_path)
    if not pcap_path.exists():
        raise PcapConversionError(f"PCAP file not found: {pcap_path}")

    work_dir = Path(tempfile.mkdtemp(prefix="pcap_conv_"))
    input_dir = work_dir / "in"
    output_dir = work_dir / "out"
    input_dir.mkdir()
    output_dir.mkdir()

    staged_pcap = input_dir / pcap_path.name
    shutil.copy(pcap_path, staged_pcap)

    cmd = [str(cfm_bin), str(input_dir), str(output_dir)]
    run_cwd = _resolve_cwd(cfm_bin)
    run_env = _build_subprocess_env()

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(run_cwd),
            env=run_env,
        )
    except subprocess.TimeoutExpired as e:
        raise PcapConversionError(
            f"PCAP conversion timed out after {timeout}s. Try a smaller capture."
        ) from e
    except OSError as e:
        raise PcapConversionError(
            f"Could not launch CICFlowMeter ({cfm_bin}): {e}. "
            "Check that Java is on PATH and the script is executable."
        ) from e

    def _fail(message: str):
        raise PcapConversionError(
            f"{message}\n"
            f"Command: {' '.join(cmd)}\n"
            f"Working directory: {run_cwd}\n"
            f"Return code: {result.returncode}\n"
            f"--- stdout ---\n{result.stdout.strip() or '(empty)'}\n"
            f"--- stderr ---\n{result.stderr.strip() or '(empty)'}"
        )

    if result.returncode != 0:
        _fail("CICFlowMeter exited with a non-zero return code.")

    # Official CICFlowMeter naming convention: "<original filename>_Flow.csv"
    output_csv = output_dir / f"{staged_pcap.name}_Flow.csv"

    if not output_csv.exists() or output_csv.stat().st_size == 0:
        # Fall back to scanning the output dir in case the build uses a
        # slightly different naming convention.
        candidates = list(output_dir.glob("*.csv"))
        if len(candidates) == 1:
            output_csv = candidates[0]
        else:
            _fail("CICFlowMeter produced no recognizable output CSV for this PCAP.")

    return output_csv
