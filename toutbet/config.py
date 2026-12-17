"""Configuration de ToutBet'.

Aucun secret n'est écrit dans le code : ils viennent des variables d'environnement.
En production, l'application refuse de démarrer si un secret manque.
"""
import os
import secrets


class ConfigError(RuntimeError):
    pass


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _secret(name: str) -> str | None:
    """Lit un secret depuis la variable NAME, ou depuis le fichier indiqué par NAME_FILE.

    Le mode fichier correspond aux secrets montés par l'orchestrateur (Docker/Kubernetes
    secrets, agent de Vault) : le secret n'apparaît ni dans `env`, ni dans `ps`, ni dans les logs.
    """
    path = os.environ.get(f"{name}_FILE")
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip() or None
    return os.environ.get(name) or None


def load_config(overrides: dict | None = None) -> dict:
    env = os.environ.get("TOUTBET_ENV", "development")
    cfg = {
        "ENV": env,
        "DATABASE": os.environ.get("TOUTBET_DATABASE", "toutbet.sqlite3"),
        "SECRET_KEY": _secret("TOUTBET_SECRET_KEY"),
        "PAYMENT_WEBHOOK_SECRET": _secret("TOUTBET_PAYMENT_WEBHOOK_SECRET"),
        # Commission plateforme en points de base (500 = 5 %)
        "PLATFORM_FEE_BP": _env_int("TOUTBET_PLATFORM_FEE_BP", 500),
        # Commission bookie maximale autorisée (1000 = 10 %)
        "MAX_BOOKIE_FEE_BP": _env_int("TOUTBET_MAX_BOOKIE_FEE_BP", 1000),
        # Délai de contestation après la proposition d'un résultat (secondes)
        "DISPUTE_WINDOW_SECONDS": _env_int("TOUTBET_DISPUTE_WINDOW_SECONDS", 3600),
        "TOKEN_TTL_SECONDS": _env_int("TOUTBET_TOKEN_TTL_SECONDS", 3600),
        "RATE_LIMIT_PER_MINUTE": _env_int("TOUTBET_RATE_LIMIT_PER_MINUTE", 120),
        "LOGIN_MAX_FAILURES": _env_int("TOUTBET_LOGIN_MAX_FAILURES", 5),
        "MAX_STAKE_CENTS": _env_int("TOUTBET_MAX_STAKE_CENTS", 100_000),  # 1 000 €
        "MAX_DEPOSIT_CENTS": _env_int("TOUTBET_MAX_DEPOSIT_CENTS", 100_000),
        # Trace SQL par requête (mode IAST maison) — jamais en production
        "IAST_TRACE": os.environ.get("TOUTBET_IAST_TRACE") == "1",
        "MAX_CONTENT_LENGTH": 16 * 1024,
        # Attente max d'un verrou SQLite avant de répondre 503 (au lieu de bloquer 30 s puis 500)
        "DB_BUSY_TIMEOUT_MS": _env_int("TOUTBET_DB_BUSY_TIMEOUT_MS", 5000),
        # Interrupteur de dégradation (chaos engineering, atelier 4) : création de paris coupée,
        # le reste de l'application (consulter, miser, retirer) continue de fonctionner.
        "BET_CREATION_ENABLED": os.environ.get("TOUTBET_BET_CREATION_ENABLED", "1") != "0",
    }
    if overrides:
        cfg.update(overrides)

    for key in ("SECRET_KEY", "PAYMENT_WEBHOOK_SECRET"):
        if not cfg.get(key):
            if cfg["ENV"] == "production":
                raise ConfigError(f"Variable d'environnement manquante pour {key}")
            # Développement / tests : secret éphémère, jamais persisté
            cfg[key] = secrets.token_hex(32)
    if cfg["ENV"] == "production" and len(cfg["SECRET_KEY"]) < 32:
        raise ConfigError("TOUTBET_SECRET_KEY trop court (32 caractères minimum)")
    if cfg["ENV"] == "production" and cfg["IAST_TRACE"]:
        raise ConfigError("IAST_TRACE interdit en production")
    return cfg
