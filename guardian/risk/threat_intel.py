"""Real exploit data: CISA KEV and FIRST EPSS, cached in SQLite.

- CISA KEV (Known Exploited Vulnerabilities): the U.S. CISA list of
  vulnerabilities attackers are known to be exploiting. Downloaded as one JSON
  file and refreshed every config.threat_intel_refresh_hours.
- FIRST EPSS (Exploit Prediction Scoring System): the probability (0-1) that a
  vulnerability will be exploited in the next 30 days. Fetched per CVE from
  the FIRST API and cached for the same period.

There is no built-in list. If the data cannot be downloaded and nothing is
cached, lookups return None ("unknown") and the summary says "unavailable".
GUARDIAN_THREAT_INTEL=offline never downloads but still uses an existing cache.
"""

import logging
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests

from guardian.core.config import config
from guardian.persistence.database import DatabaseManager

logger = logging.getLogger(__name__)

_HEADERS = {"User-Agent": "guardian-security-scanner", "Accept": "application/json"}
_EPSS_BATCH = 100


class ThreatIntelService:
    def __init__(self, db: Optional[DatabaseManager] = None, mode: Optional[str] = None, timeout: int = 60):
        self.db = db or DatabaseManager()
        self.mode = (mode or config.threat_intel_mode).lower()
        self.timeout = timeout
        self.max_age = timedelta(hours=config.threat_intel_refresh_hours)
        self._session = requests.Session()
        self._session.headers.update(_HEADERS)

    # --- public API ---------------------------------------------------------

    def lookup(self, cve_ids: Iterable[str]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
        """Returns ({cve: {"kev": bool|None, "epss": float|None, "percentile": float|None}}, summary).
        kev/epss are None when the data is not available, never a guess."""
        cves = sorted({c.strip().upper() for c in cve_ids if c and c.upper().startswith("CVE-")})
        kev_summary = self._ensure_kev()
        kev_known = kev_summary["status"] in ("live", "cached", "stale")
        kev_set = self._kev_members(cves) if kev_known else set()
        epss_rows, epss_summary = self._ensure_epss(cves)

        result = {}
        for cve in cves:
            row = epss_rows.get(cve)
            result[cve] = {
                "kev": (cve in kev_set) if kev_known else None,
                "epss": row[0] if row else None,
                "percentile": row[1] if row else None,
            }
        return result, {"kev": kev_summary, "epss": epss_summary}

    # --- KEV ----------------------------------------------------------------

    def _meta(self, source: str) -> Optional[Dict[str, Any]]:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM threat_intel_meta WHERE source = ?;", (source,)).fetchone()
            return dict(row) if row else None

    def _set_meta(self, conn, source: str, status: str, detail: str, entries: int, fetched_at: Optional[str]):
        conn.execute(
            """INSERT OR REPLACE INTO threat_intel_meta (source, fetched_at, status, detail, entries)
               VALUES (?, ?, ?, ?, ?);""",
            (source, fetched_at, status, detail, entries),
        )

    def _is_fresh(self, fetched_at: Optional[str]) -> bool:
        if not fetched_at:
            return False
        try:
            return datetime.utcnow() - datetime.fromisoformat(fetched_at) < self.max_age
        except ValueError:
            return False

    def _ensure_kev(self) -> Dict[str, Any]:
        meta = self._meta("cisa_kev")
        has_cache = bool(meta and meta.get("fetched_at") and meta.get("entries"))
        summary = lambda status, detail="": {  # noqa: E731
            "source": "CISA KEV",
            "status": status,
            "fetched_at": meta.get("fetched_at") if meta else None,
            "entries": meta.get("entries") if meta else 0,
            "detail": detail,
        }
        if has_cache and self._is_fresh(meta["fetched_at"]):
            return summary("cached")
        if self.mode == "offline":
            return summary("stale", "offline mode; using old cached copy") if has_cache else summary(
                "unavailable", "offline mode and no cached copy"
            )
        try:
            resp = self._session.get(config.kev_feed_url, timeout=self.timeout)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities") or []
            if not vulns:
                raise ValueError("feed contained no vulnerabilities")
        except Exception as e:
            reason = f"download failed: {type(e).__name__}: {str(e)[:150]}"
            logger.warning("CISA KEV %s", reason)
            return summary("stale", reason) if has_cache else summary("unavailable", reason)

        now = datetime.utcnow().isoformat()
        with self.db.get_connection() as conn:
            conn.execute("DELETE FROM kev_entries;")
            conn.executemany(
                """INSERT OR REPLACE INTO kev_entries
                   (cve_id, vendor, product, date_added, known_ransomware) VALUES (?, ?, ?, ?, ?);""",
                [
                    (
                        v.get("cveID", "").upper(), v.get("vendorProject"), v.get("product"),
                        v.get("dateAdded"), v.get("knownRansomwareCampaignUse"),
                    )
                    for v in vulns if v.get("cveID")
                ],
            )
            self._set_meta(conn, "cisa_kev", "live", "", len(vulns), now)
        meta = {"fetched_at": now, "entries": len(vulns)}
        return summary("live")

    def _kev_members(self, cves: List[str]) -> set:
        if not cves:
            return set()
        with self.db.get_connection() as conn:
            marks = ",".join("?" * len(cves))
            rows = conn.execute(f"SELECT cve_id FROM kev_entries WHERE cve_id IN ({marks});", cves).fetchall()
            return {r["cve_id"] for r in rows}

    # --- EPSS ---------------------------------------------------------------

    def _ensure_epss(self, cves: List[str]) -> Tuple[Dict[str, Tuple[float, float]], Dict[str, Any]]:
        summary = {"source": "FIRST EPSS", "status": "not needed", "requested": len(cves), "scored": 0, "detail": ""}
        if not cves:
            return {}, summary

        cached: Dict[str, Optional[Tuple[float, float]]] = {}
        stale: Dict[str, Optional[Tuple[float, float]]] = {}
        with self.db.get_connection() as conn:
            marks = ",".join("?" * len(cves))
            for r in conn.execute(f"SELECT * FROM epss_scores WHERE cve_id IN ({marks});", cves).fetchall():
                value = (r["epss"], r["percentile"]) if r["epss"] is not None else None
                (cached if self._is_fresh(r["fetched_at"]) else stale)[r["cve_id"]] = value
        missing = [c for c in cves if c not in cached]

        fetched: Dict[str, Optional[Tuple[float, float]]] = {}
        error = ""
        if missing and self.mode != "offline":
            try:
                fetched = self._fetch_epss(missing)
            except Exception as e:
                error = f"download failed: {type(e).__name__}: {str(e)[:150]}"
                logger.warning("FIRST EPSS %s", error)
        elif missing:
            error = "offline mode"

        # Use stale cache only for CVEs we could not refresh.
        merged = {**{c: v for c, v in stale.items() if c not in fetched}, **cached, **fetched}
        scores = {c: v for c, v in merged.items() if v is not None}
        summary["scored"] = len(scores)
        covered = len([c for c in cves if c in merged])
        if not missing:
            summary["status"] = "cached"
        elif not error:
            summary["status"] = "live"
        elif covered:
            summary["status"] = "partial"
        else:
            summary["status"] = "unavailable"
        summary["detail"] = error
        return scores, summary

    def _fetch_epss(self, cves: List[str]) -> Dict[str, Optional[Tuple[float, float]]]:
        now = datetime.utcnow().isoformat()
        result: Dict[str, Optional[Tuple[float, float]]] = {}
        for i in range(0, len(cves), _EPSS_BATCH):
            batch = cves[i: i + _EPSS_BATCH]
            resp = self._session.get(
                config.epss_api_url, params={"cve": ",".join(batch), "limit": len(batch)}, timeout=self.timeout
            )
            resp.raise_for_status()
            rows = {d["cve"].upper(): d for d in resp.json().get("data", []) if d.get("cve")}
            for cve in batch:
                d = rows.get(cve)
                result[cve] = (float(d["epss"]), float(d.get("percentile", 0))) if d else None
            with self.db.get_connection() as conn:
                conn.executemany(
                    """INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile, score_date, fetched_at)
                       VALUES (?, ?, ?, ?, ?);""",
                    [
                        (cve, *(result[cve] or (None, None)), (rows.get(cve) or {}).get("date"), now)
                        for cve in batch
                    ],
                )
        return result
