import os
import uuid

import requests


BASE_URL = os.getenv("TEST_BASE_URL", "http://localhost:8000")
REGISTER_URL = f"{BASE_URL}/api/register"


def _client() -> requests.Session:

    s = requests.Session()
    s.trust_env = False
    return s


def test_ok():
    """Успешная регистрация нового пользователя."""
    login = f"user_ok_{uuid.uuid4().hex[:8]}"
    client = _client()
    r = client.post(
        REGISTER_URL,
        json={"login": login, "password": "Aa1!!!!!!!"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data.get("message") == "пользователь создан"


def test_dup():
    """Повторная регистрация с тем же логином даёт 409."""
    login = f"user_dup_{uuid.uuid4().hex[:8]}"
    payload = {"login": login, "password": "Aa1!!!!!!!"}

    # первая регистрация — должна пройти
    client = _client()

    r1 = client.post(REGISTER_URL, json=payload)
    assert r1.status_code == 200

    # вторая регистрация с тем же логином — конфликт
    r2 = client.post(REGISTER_URL, json=payload)
    assert r2.status_code == 409


def test_weak():
    """Слабый пароль должен вернуть 422 (ошибка валидации)."""
    client = _client()
    r = client.post(
        REGISTER_URL,
        json={"login": "user_weak", "password": "123"},
    )
    assert r.status_code == 422