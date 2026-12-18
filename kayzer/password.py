"""Parola politikası (Qt'den bağımsız)."""
from __future__ import annotations

import re
from typing import Tuple

SYMBOL_RE = re.compile(r"[!@#$%^&*(),.?\":{}|<>]")
MIN_LENGTH = 12


def password_score(password: str) -> int:
    """0-100 arası güç puanı (5 kuralın her biri 20 puan)."""
    checks = (len(password) >= MIN_LENGTH, re.search(r"[A-Z]", password), re.search(r"[a-z]", password),
              re.search(r"\d", password), SYMBOL_RE.search(password))
    return 20 * sum(1 for c in checks if c)


def check_password_strength(password: str) -> Tuple[bool, str]:
    """Katı şifre kuralları: Min 12 karakter, Büyük, Küçük, Rakam, Sembol."""
    if len(password) < MIN_LENGTH:
        return False, "En az 12 karakter olmalı"
    if not re.search(r"[A-Z]", password):
        return False, "Büyük harf içermeli"
    if not re.search(r"[a-z]", password):
        return False, "Küçük harf içermeli"
    if not re.search(r"\d", password):
        return False, "Rakam içermeli"
    if not SYMBOL_RE.search(password):
        return False, "Sembol içermeli"
    return True, "Güçlü"
