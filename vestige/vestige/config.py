"""Project configuration: defaults, overrides in <project>/config.json, validation."""
import copy
import hashlib
import json
import math

# tpr/fpr are working assumptions, not measurements. Tune them per engagement.
# cost is a relative figure used only to rank re-checks.
DEFAULTS = {
    "half_life_days": {
        "port": 14, "service": 45, "resolves": 7, "cname": 30, "nxdomain": 7,
        "header": 30, "server": 45, "cookie-no-secure": 30, "cookie-no-httponly": 30,
        "cert-fp": 90, "cert-san": 90, "cert-expires": 90, "cert-self-signed": 90,
        "tls": 90, "listed": 90,
    },
    "methods": {
        "nmap-syn": {"tpr": 0.98, "fpr": 0.01, "cost": 3, "family": "nmap"},
        "nmap-connect": {"tpr": 0.97, "fpr": 0.01, "cost": 3, "family": "nmap"},
        "nmap-udp": {"tpr": 0.80, "fpr": 0.03, "cost": 8, "family": "nmap"},
        "nmap-sv": {"tpr": 0.85, "fpr": 0.08, "cost": 5, "family": "nmap-sv"},
        "nmap-tls": {"tpr": 0.95, "fpr": 0.03, "cost": 4, "family": "nmap-tls"},
        "dig": {"tpr": 0.98, "fpr": 0.01, "cost": 1, "family": "dns"},
        "curl": {"tpr": 0.97, "fpr": 0.01, "cost": 1, "family": "http"},
        "openssl": {"tpr": 0.99, "fpr": 0.005, "cost": 1, "family": "x509"},
        "name-list": {"tpr": 0.70, "fpr": 0.25, "cost": 1, "family": "name-list"},
        "manual": {"tpr": 0.99, "fpr": 0.01, "cost": 10, "family": "manual"},
    },
    "prior": 0.5,
    "repeat_discount": 0.9,
    "repeat_window_days": 1.0,
    "contest_window_days": 2.0,
    "confirmed_at": 0.85,
    "refuted_at": 0.15,
    "min_hypothesis": 0.15,
}


def validate(cfg):
    if not 0 < cfg["prior"] < 1:
        raise ValueError("prior must be between 0 and 1")
    if not 0 <= cfg["repeat_discount"] <= 1:
        raise ValueError("repeat_discount must be in [0, 1]")
    for key in ("repeat_window_days", "contest_window_days"):
        if cfg[key] <= 0:
            raise ValueError(f"{key} must be positive")
    if not 0 <= cfg["refuted_at"] < cfg["confirmed_at"] <= 1:
        raise ValueError("need 0 <= refuted_at < confirmed_at <= 1")
    for name, days in cfg["half_life_days"].items():
        if days <= 0:
            raise ValueError(f"half_life_days.{name} must be positive")
    for name, method in cfg["methods"].items():
        if not 0 < method["fpr"] < method["tpr"] < 1:
            raise ValueError(f"methods.{name}: need 0 < fpr < tpr < 1")
        if method["cost"] <= 0:
            raise ValueError(f"methods.{name}.cost must be positive")


def _merge(base, extra, path=""):
    for key, value in extra.items():
        if key not in base:
            raise ValueError(f"unknown config key: {path}{key}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ValueError(f"{path}{key} must be an object")
            _merge(base[key], value, f"{path}{key}.")
        else:
            wanted = str if isinstance(base[key], str) else (int, float)
            if not isinstance(value, wanted) or isinstance(value, bool) \
                    or (isinstance(value, float) and not math.isfinite(value)):
                raise ValueError(f"wrong type for {path}{key}")
            base[key] = value


def load(project):
    cfg = copy.deepcopy(DEFAULTS)
    path = project / "config.json"
    if path.exists():
        _merge(cfg, json.loads(path.read_text()))
    validate(cfg)
    return cfg


def set_value(project, dotted, raw):
    path = project / "config.json"
    stored = json.loads(path.read_text()) if path.exists() else {}
    patch = leaf = {}
    *parents, last = dotted.split(".")
    for part in parents:
        leaf[part] = {}
        leaf = leaf[part]
    try:
        leaf[last] = json.loads(raw)
    except json.JSONDecodeError:
        leaf[last] = raw
    # validate the merged result before anything touches disk
    trial = copy.deepcopy(DEFAULTS)
    _merge(trial, stored)
    _merge(trial, patch)
    validate(trial)
    node = stored
    for part in parents:
        node = node.setdefault(part, {})
    node[last] = leaf[last]
    path.write_text(json.dumps(stored, indent=2) + "\n")


def digest(cfg):
    blob = json.dumps(cfg, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()[:16]
