"""Ateliers 3 et 4 : secrets, logs sans données sensibles, mode dégradé (chaos engineering)."""
import io
import logging

import pytest

from toutbet.config import ConfigError, load_config
from toutbet.logsafe import RedactingFilter, redact


# ------------------------------------------------------------------ Atelier 3 : secrets

def test_secret_read_from_mounted_file(tmp_path, monkeypatch):
    f = tmp_path / "secret_key"
    f.write_text("s" * 48 + "\n", encoding="utf-8")
    monkeypatch.setenv("TOUTBET_SECRET_KEY_FILE", str(f))
    monkeypatch.delenv("TOUTBET_SECRET_KEY", raising=False)
    assert load_config()["SECRET_KEY"] == "s" * 48


def test_production_refuses_missing_secret(monkeypatch):
    for v in ("TOUTBET_SECRET_KEY", "TOUTBET_SECRET_KEY_FILE",
              "TOUTBET_PAYMENT_WEBHOOK_SECRET", "TOUTBET_PAYMENT_WEBHOOK_SECRET_FILE"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("TOUTBET_ENV", "production")
    with pytest.raises(ConfigError):
        load_config()


def test_production_refuses_weak_secret(monkeypatch):
    monkeypatch.setenv("TOUTBET_ENV", "production")
    monkeypatch.setenv("TOUTBET_SECRET_KEY", "court")
    monkeypatch.setenv("TOUTBET_PAYMENT_WEBHOOK_SECRET", "w" * 40)
    with pytest.raises(ConfigError):
        load_config()


# ------------------------------------------------------------------ Atelier 4 : logs PCI-DSS / RGPD

@pytest.mark.parametrize("raw", [
    "paiement carte 4111 1111 1111 1111 refusé",
    "pan=4111-1111-1111-1111",
    "carte 5555555555554444",
])
def test_card_numbers_are_masked(raw):
    out = redact(raw)
    assert "4111 1111 1111" not in out and "411111111111" not in out and "555555555555" not in out
    assert "MASQUÉ" in out


def test_non_card_numbers_are_kept():
    # timestamp, identifiants : pas un numéro de carte valide (Luhn) -> conservés pour l'enquête
    assert redact("bet_id=1800000000123 amount=1000") == "bet_id=1800000000123 amount=1000"


@pytest.mark.parametrize("raw,secret", [
    ('{"username": "alice", "password": "MotDePasse-123"}', "MotDePasse-123"),
    ("login password=hunter2hunter2 ip=1.2.3.4", "hunter2hunter2"),
    ("Authorization: Bearer abcDEF123456789xyz", "abcDEF123456789xyz"),
    ('headers={"X-Signature": "deadbeefcafe"}', "deadbeefcafe"),
])
def test_secrets_are_masked(raw, secret):
    assert secret not in redact(raw)


def test_filter_applies_to_real_log_records():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    log = logging.getLogger("toutbet.test.redaction")
    log.addHandler(handler)
    log.propagate = False
    try:
        log.warning("echec paiement carte=%s password=%s", "4111111111111111", "secret-du-parieur")
        try:
            raise ValueError("token=abc123abc123abc123")
        except ValueError:
            log.exception("erreur")
    finally:
        log.removeHandler(handler)
    out = stream.getvalue()
    assert "4111111111111111" not in out
    assert "secret-du-parieur" not in out
    assert "abc123abc123abc123" not in out
    assert "****1111" in out


def test_app_logs_never_contain_passwords(api, client, caplog):
    caplog.set_level(logging.INFO)
    client.post("/auth/register", json={"username": "victime", "password": "Tres-Secret-987"})
    client.post("/auth/login", json={"username": "victime", "password": "mauvais-mdp-456"})
    assert "Tres-Secret-987" not in caplog.text
    assert "mauvais-mdp-456" not in caplog.text


# ------------------------------------------------------------------ Atelier 4 : chaos / mode dégradé

def test_bet_creation_down_keeps_app_usable(api, app, client):
    bookie, p = api.user(), api.user(deposit_cents=5000)
    bet = api.bet(bookie, [p])                       # pari créé avant la panne
    app.config["BET_CREATION_ENABLED"] = False       # panne simulée du service de création
    r = client.post("/bets", json={"title": "Nouveau pari", "closes_at": app.config["CLOCK"]() + 3600},
                    headers=bookie["h"])
    assert r.status_code == 503 and r.json["error"] == "bet_creation_unavailable"
    assert r.headers["Retry-After"] == "60"
    # le reste de l'application fonctionne : consulter, miser, portefeuille
    assert client.get(f"/bets/{bet}", headers=p["h"]).status_code == 200
    assert api.wager(p, bet, amount=1000).status_code == 201
    assert api.balance(p) == 4000
    app.config["BET_CREATION_ENABLED"] = True
    assert client.post("/bets", json={"title": "Nouveau pari", "closes_at": app.config["CLOCK"]() + 3600},
                       headers=bookie["h"]).status_code == 201
