Запуск

1. Скопировать переменные окружения:

```bash
cp .env.example .env
```

2. Собрать и запустить все сервисы:

```bash
docker compose up --build
```

После запуска:

- frontend: http://localhost:3000 (страница регистрации)
- backend API: http://localhost:8000 (эндпойнт `POST /api/register`)

Пример запроса регистрации

```bash
curl -XPOST localhost:8000/api/register \
  -H "Content-Type: application/json" \
  -d '{"login":"test","password":"Aa1!!!!!!"}'
```

Структура

- frontend — React/TS (форма регистрации /register, валидация login/password)
- backend — Go, chi, Argon2id, PostgreSQL (эндпойнт `/api/register`, логирование)
- db — PostgreSQL (таблица `users`)

Безопасность

- пароли не хранятся в открытом виде
- Argon2id с параметрами (читаются из `ARGON2_*` в `.env`)
- уникальный login (уникальный индекс в БД)
- без логирования сырых паролей, только логины и статусы операций
