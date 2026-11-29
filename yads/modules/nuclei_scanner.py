
import fcntl
import logging
import subprocess
import shutil
import json
import os
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional
from yads.core.base import BaseScannerModule

# Requests per second passed to nuclei as -rl. Nuclei's own default is 150,
# which is what filled a home router's NAT table: every request leaves a
# conntrack entry that lingers a minute or two after the connection closes,
# so the table settles at roughly rate x lifetime (~6,900 entries measured
# against one target on 2026-09-12). Overridable via the SystemConfig key
# NUCLEI_RATE_LIMIT; 0 there drops the flag and restores nuclei's default.
NUCLEI_RATE_LIMIT_DEFAULT = 20
NUCLEI_RATE_LIMIT_KEY = "NUCLEI_RATE_LIMIT"

# How many nuclei processes may run at once on one worker host. Each one takes
# 1.1-1.4 GB RSS; on 2026-11-26 six ran in parallel (one per Celery process)
# on the 8 GB yads VM and the kernel OOM-killed them over and over. Extra scans
# wait for a free slot instead -- slower, but they finish. Slots are lock files
# shared by all worker processes of the container (fcntl locks die with the
# process, so a crashed scan never leaks a slot). SystemConfig key
# NUCLEI_MAX_PARALLEL overrides; anything unusable falls back to the default.
NUCLEI_MAX_PARALLEL_DEFAULT = 2
NUCLEI_MAX_PARALLEL_KEY = "NUCLEI_MAX_PARALLEL"
NUCLEI_MAX_PARALLEL_CAP = 32
NUCLEI_SLOT_DIR = os.environ.get("NUCLEI_SLOT_DIR", "/tmp/yads-nuclei-slots")
# Give up waiting after this long. Must leave room for the 20 min nuclei run
# inside Celery's 60 min task_time_limit (worker_core.py), or the hard kill
# hits mid-wait; a skipped scan is picked up again by the next run.
NUCLEI_SLOT_WAIT_S = 25 * 60
NUCLEI_SLOT_POLL_S = 5


class NucleiSlotTimeout(Exception):
    pass


@contextmanager
def nuclei_slot(max_parallel: int, slot_dir: str = None, wait_s: float = None,
                poll_s: float = None, logger=None):
    """Hold one of *max_parallel* host-wide slots while the block runs."""
    slot_dir = slot_dir or NUCLEI_SLOT_DIR
    wait_s = NUCLEI_SLOT_WAIT_S if wait_s is None else wait_s
    poll_s = NUCLEI_SLOT_POLL_S if poll_s is None else poll_s
    os.makedirs(slot_dir, exist_ok=True)
    deadline = time.monotonic() + wait_s
    announced = False
    while True:
        for i in range(max_parallel):
            fh = open(os.path.join(slot_dir, f"slot{i}.lock"), "w")
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                fh.close()
                continue
            try:
                yield i
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
                fh.close()
            return
        if time.monotonic() >= deadline:
            raise NucleiSlotTimeout(f"no free nuclei slot after {int(wait_s)}s ({max_parallel} in use)")
        if logger and not announced:
            logger.info(f"[Nuclei] {max_parallel} scans already running -- waiting for a free slot")
            announced = True
        time.sleep(poll_s)


class NucleiScanner(BaseScannerModule):
    """
    Active Vulnerability Scanner using Nuclei.
    Requires 'nuclei' binary to be installed.
    """
    @property
    def module_name(self) -> str:
        return "nuclei_scanner"

    def __init__(self, db_session=None):
        super().__init__(db_session)
        self.logger = logging.getLogger("yads-worker")

    def _rate_limit(self) -> int:
        """Requests/s for nuclei. Falls back to the default on anything
        unusable -- a typo in the setting must not silently unleash 150/s."""
        if not self.db:
            return NUCLEI_RATE_LIMIT_DEFAULT
        try:
            from yads.models import SystemConfig
            conf = self.db.get(SystemConfig, NUCLEI_RATE_LIMIT_KEY)
            if not conf:
                return NUCLEI_RATE_LIMIT_DEFAULT
            wert = int(str(conf.value).strip())
            if wert == 0:
                return 0          # bewusst abgeschaltet
            if wert < 0:
                return NUCLEI_RATE_LIMIT_DEFAULT
            return wert
        except (ValueError, TypeError, AttributeError):
            return NUCLEI_RATE_LIMIT_DEFAULT
        except Exception as exc:   # DB nicht erreichbar o.ae. -- nie den Scan daran aufhaengen
            self.logger.warning(f"[Nuclei] Could not read {NUCLEI_RATE_LIMIT_KEY}: {exc}")
            return NUCLEI_RATE_LIMIT_DEFAULT

    def _max_parallel(self) -> int:
        """Concurrent nuclei processes per host; never 0 (that would block forever)."""
        if not self.db:
            return NUCLEI_MAX_PARALLEL_DEFAULT
        try:
            from yads.models import SystemConfig
            conf = self.db.get(SystemConfig, NUCLEI_MAX_PARALLEL_KEY)
            if not conf:
                return NUCLEI_MAX_PARALLEL_DEFAULT
            wert = int(str(conf.value).strip())
            if wert < 1:
                return NUCLEI_MAX_PARALLEL_DEFAULT
            return min(wert, NUCLEI_MAX_PARALLEL_CAP)
        except (ValueError, TypeError, AttributeError):
            return NUCLEI_MAX_PARALLEL_DEFAULT
        except Exception as exc:
            self.logger.warning(f"[Nuclei] Could not read {NUCLEI_MAX_PARALLEL_KEY}: {exc}")
            return NUCLEI_MAX_PARALLEL_DEFAULT

    def _build_command(self, target_url: str) -> List[str]:
        """The nuclei argv. Separate from run_scan so the rate limit is
        testable without spawning the binary."""
        cmd = ["nuclei", "-u", target_url, "-j", "-silent", "-nc"]
        rate = self._rate_limit()
        if rate > 0:
            cmd.extend(["-rl", str(rate)])
        return cmd

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        results = {
            "findings": [],
            "stats": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0},
            "raw_output": "",
            "error": None,
            "version": None
        }
        
        if not shutil.which("nuclei"):
            self.logger.error("Nuclei binary not found. Please install projectdiscovery/nuclei.")
            results["error"] = "Nuclei binary not found"
            return results

        # ----------------------------------------------------
        # Get Tenant Context for Nuclei Pro Key
        # ----------------------------------------------------
        from yads.models import Target, Tenant
        from sqlmodel import select
        
        nuclei_key = None
        # We need to find the tenant for this target.
        # Assumption: 'target' argument is just a string URL/Domain.
        # In a real worker, we might have the target_id passed or we can query by domain.
        
        if self.db:
             # Try to find target by domain (exact match logic for now)
             # Strip protocol for domain matching if needed, but Target.domain is usually just domain
             domain_part = target.replace("https://", "").replace("http://", "").split("/")[0]
             
             # Try exact match first
             db_target = self.db.exec(select(Target).where(Target.domain == domain_part)).first()
             if not db_target:
                 # Try finding by looking if target contains domain? 
                 # For now, simplistic lookup. A better way would be passing target_id to run_scan, 
                 # but BaseScannerModule interface uses string.
                 pass
             
             if db_target and db_target.tenant_id:
                 tenant = self.db.get(Tenant, db_target.tenant_id)
                 if tenant and tenant.nuclei_api_key:
                     nuclei_key = tenant.nuclei_api_key
                     self.logger.info(f"Using Nuclei Pro API Key for Tenant: {tenant.name}")

        self.logger.info(f"Starting Nuclei scan for {target}...")
        
        # Prepare target URL (ensure protocol)
        target_url = target
        if not target_url.startswith("http"):
             pass
        
        # Command Structure
        # -json: JSON output line by line
        # -silent: No banner
        # -nc: No colors (easier to parse if strict)
        cmd = self._build_command(target_url)

        # Inject Key if present
        env_vars = os.environ.copy()
        if nuclei_key:
            # Option 1: Env Var (Preferred)
            env_vars["PDCP_API_KEY"] = nuclei_key
            # Option 2: CLI Flag (less secure in process list)
            # cmd.extend(["-auth-key", nuclei_key]) 
        
        self.logger.info(f"Executing: {' '.join(cmd)}")
        
        proc = None
        try:
            # 20 minutes timeout - Nuclei can be long if many templates
            with nuclei_slot(self._max_parallel(), logger=self.logger):
                self.logger.info(f"Command started: {' '.join(cmd)}")
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_vars)
                try:
                    stdout, stderr = proc.communicate(timeout=1200)
                except subprocess.TimeoutExpired:
                    proc.kill()       # inside the slot: free it only once the process is gone
                    proc.communicate()
                    raise
            self.logger.info(f"Command finished. Return code: {proc.returncode}") 
            
            results["raw_output"] = stdout # Save full JSON lines dump
            
            # Parse Findings
            for line in stdout.splitlines():
                if not line.strip(): continue
                try:
                    finding = json.loads(line)
                    
                    # Extract key info
                    info = finding.get("info", {})
                    severity = info.get("severity", "unknown").lower()
                    
                    # Update stats
                    if severity in results["stats"]:
                        results["stats"][severity] += 1
                    else:
                        results["stats"]["unknown"] += 1
                        
                    clean_finding = {
                        "template_id": finding.get("template-id"),
                        "name": info.get("name"),
                        "severity": severity,
                        "type": finding.get("type"),
                        "matched_at": finding.get("matched-at"),
                        "matcher_name": finding.get("matcher-name"),
                        "description": info.get("description"),
                        "curl_command": finding.get("curl-command")
                    }
                    results["findings"].append(clean_finding)

                    # Stream finding in real-time to Splunk SIEM
                    try:
                        from yads.core.splunk_logger import splunk_logger
                        splunk_logger.send_finding_event(
                            finding_type=f"vulnerability:{clean_finding['template_id']}",
                            domain=target_domain,
                            severity=severity,
                            mitre_id="T1595.002",
                            details=clean_finding
                        )
                    except Exception:
                        pass
                    
                except json.JSONDecodeError:
                    pass
            
            # Sort findings by severity (Critical -> Low)
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
            results["findings"].sort(key=lambda x: severity_order.get(x["severity"], 99))
            
            self.logger.info(f"Nuclei Scan Completed. Stats: {results['stats']}")
            
            if proc.returncode != 0:
                self.logger.warning(f"Nuclei exited with code {proc.returncode}. Stderr: {stderr}")
                if not results["findings"]:
                     results["error"] = f"Nuclei Error: {stderr}"

        except NucleiSlotTimeout as e:
            results["error"] = str(e)
            self.logger.error(f"Nuclei scan skipped: {e}")
        except subprocess.TimeoutExpired:
            results["error"] = "Scan timed out (20mins)"
            self.logger.error("Nuclei scan timed out.")
        except Exception as e:
            self.logger.error(f"Nuclei Execution Failed: {e}")
            results["error"] = str(e)
            
        return results
