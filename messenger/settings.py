"""Centralized configuration and optional certificate-verified TLS."""
import json
import ssl
from pathlib import Path

def load(path="config.json"):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg["port"], int) or not 0 <= cfg["port"] <= 65535:
        raise ValueError("Invalid port")
    if not cfg["tls"] and cfg["host"] not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("TLS is required for non-loopback use")
    return cfg

def server_tls(cfg):
    if not cfg["tls"]:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["certificate"], cfg["private_key"])
    return ctx

def client_tls(cfg):
    if not cfg["tls"]:
        return None
    ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx
