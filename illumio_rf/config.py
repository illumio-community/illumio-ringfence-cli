"""Connection settings from an INI file and environment variables. Environment variables win.

Pass the API secret in the ILLUMIO_API_SECRET environment variable rather than in a file.
"""

import configparser
import os

ENV_MAP = {
    "url": "ILLUMIO_PCE_URL",
    "org_id": "ILLUMIO_ORG_ID",
    "api_key": "ILLUMIO_API_KEY",
    "api_secret": "ILLUMIO_API_SECRET",
    "ca_bundle": "ILLUMIO_CA_BUNDLE",
}

LABEL_KEYS = {"app_key": "app", "env_key": "env", "role_key": "role", "loc_key": "loc"}

DEFAULTS = {
    "org_id": "1",
    "ca_bundle": "",
}


def load_config(path=None):
    cfg = dict(DEFAULTS)
    candidates = [path] if path else ["illumio.ini", os.path.expanduser("~/.illumio-rf.ini")]
    for p in candidates:
        if p and os.path.exists(p):
            # interpolation=None: a % in a value, such as in a secret, is kept as it is
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read(p, encoding="utf-8-sig")
            except (configparser.Error, UnicodeDecodeError) as e:
                raise SystemExit("Cannot read the config file {}: {}".format(p, e))
            if cp.has_section("pce"):
                cfg.update({k: v for k, v in cp.items("pce") if v != ""})
            if cp.has_section("labels"):
                for k in LABEL_KEYS:
                    v = cp.get("labels", k[:-4], fallback="")
                    if v:
                        cfg[k] = v
            break
        elif path:
            raise SystemExit("Config file not found: {}".format(path))
    # ILLUMIO_PCE takes host:port without a scheme. ILLUMIO_PCE_URL takes precedence.
    if os.environ.get("ILLUMIO_PCE") and not os.environ.get("ILLUMIO_PCE_URL"):
        cfg["url"] = os.environ["ILLUMIO_PCE"]
    for key, env in ENV_MAP.items():
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    for k, v in LABEL_KEYS.items():
        cfg.setdefault(k, v)
    missing = [k for k in ("url", "api_key", "api_secret") if not cfg.get(k)]
    if missing:
        raise SystemExit("Missing settings: {}. Set them in illumio.ini or in the environment variables {}"
                         .format(", ".join(missing), ", ".join("ILLUMIO_PCE_URL or ILLUMIO_PCE" if k == "url" else ENV_MAP[k]
                                   for k in missing)))
    if cfg["url"].lower().startswith("http://"):
        raise SystemExit("The PCE URL must start with https://. The API key is not sent over plain HTTP.")
    if not cfg["url"].lower().startswith("https://"):
        cfg["url"] = "https://" + cfg["url"]
    return cfg
