"""Masquage des données sensibles dans les logs (atelier 4 — conformité PCI-DSS / RGPD).

Défense en profondeur : l'application ne journalise jamais volontairement de mot de passe ni de
numéro de carte (les cartes ne transitent que chez le prestataire de paiement). Ce filtre rattrape
les erreurs : il s'applique à TOUS les handlers de logs et remplace, avant écriture :
  - les numéros de carte bancaire (13 à 19 chiffres, avec ou sans espaces/tirets, contrôle de Luhn) ;
  - les valeurs des champs password / mot_de_passe / secret / token / cvv ;
  - les jetons Bearer et les en-têtes X-Signature.
"""
import logging
import re

_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_KV = re.compile(r"(?i)(\"?(?:password|passwd|mot_de_passe|secret|token|cvv|cvc|pan)\"?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&}]+)")
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+")
_SIG = re.compile(r"(?i)(x-signature\"?\s*[:=]\s*\"?)[0-9a-f]+")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _mask_card(m: re.Match) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return f"[CARTE MASQUÉE ****{digits[-4:]}]"
    return m.group(0)


def redact(text: str) -> str:
    text = _CARD.sub(_mask_card, text)
    text = _KV.sub(lambda m: m.group(1) + "[MASQUÉ]", text)
    text = _BEARER.sub(r"\1 [MASQUÉ]", text)
    text = _SIG.sub(r"\1[MASQUÉ]", text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # message mal formé : on le laisse passer tel quel au handler
            return True
        clean = redact(message)
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        record.msg, record.args = clean, None
        return True


_FILTER = RedactingFilter()


def install_redaction() -> None:
    """Ajoute le filtre à tous les handlers du logger racine (idempotent)."""
    root = logging.getLogger()
    for handler in root.handlers:
        if _FILTER not in handler.filters:
            handler.addFilter(_FILTER)
