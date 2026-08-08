"""Safe subprocess execution for Termux."""
import shutil
import subprocess
from typing import List, Optional, Dict, Any


class SubprocessError(Exception):
    """Subprocess execution failed."""
    pass


def run_safe(
    command: List[str],
    timeout: float = 30.0,
    capture_output: bool = True,
    check: bool = False,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run a command safely without shell=True."""
    binary = command[0]
    if not shutil.which(binary):
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Binary not found: {binary}",
        }

    try:
        result = subprocess.run(
            command,
            timeout=timeout,
            capture_output=capture_output,
            text=True,
            check=check,
            cwd=cwd,
            env=env,
            shell=False,
        )
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s",
        }
    except FileNotFoundError:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Binary not found: {binary}",
        }
    except Exception as e:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
        }


def run_dns_lookup(hostname: str, record_type: str = "A", timeout: float = 10.0) -> Dict[str, Any]:
    """Run nslookup as fallback DNS resolver."""
    if shutil.which("nslookup"):
        return run_safe(["nslookup", "-type=" + record_type, hostname], timeout=timeout)
    elif shutil.which("dig"):
        return run_safe(["dig", "+short", record_type, hostname], timeout=timeout)
    elif shutil.which("host"):
        return run_safe(["host", "-t", record_type, hostname], timeout=timeout)
    return {
        "success": False,
        "returncode": -1,
        "stdout": "",
        "stderr": "No DNS utility found. Install dnsutils: pkg install dnsutils",
    }
