import { useState } from "react";

type TabKey = "guide" | "register" | "login" | "protected" | "mfa";

function App() {
  const [activeTab, setActiveTab] = useState<TabKey>("guide");

  const [login, setLogin] = useState("");
  const [password, setPassword] = useState("");

  const [errors, setErrors] = useState({
    login: "",
    password: ""
  });

  const [msg, setMsg] = useState("");

  const [strength, setStrength] = useState({
    level: "",
    color: ""
  });

  // токен и роль после успешного логина
  const [token, setToken] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);

  // профиль / защищённые ответы
  const [profileInfo, setProfileInfo] = useState("");

  // смена пароля
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");

  // MFA
  const [mfaLogin, setMfaLogin] = useState("");
  const [mfaCode, setMfaCode] = useState("");

  
  function checkPasswordStrength(pwd: string): void {
    if (!pwd) {
      setStrength({ level: "", color: "" });
      return;
    }

    let score = 0;

    if (pwd.length >= 8) score++;
    if (/[a-z]/.test(pwd)) score++;
    if (/[A-Z]/.test(pwd)) score++;
    if (/\d/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;

    if (score <= 2) {
      setStrength({ level: "Слабый", color: "#ff4d4d" });
    } else if (score <= 4) {
      setStrength({ level: "Средний", color: "#f7b731" });
    } else {
      setStrength({ level: "Сильный", color: "#20bf6b" });
    }
  }

  function validate() {
    const newErrors = { login: "", password: "" };
    let ok = true;

    
  const loginRegex = /^[a-zA-Z0-9._-]{3,32}$/;


    if (!login.trim()) {
      newErrors.login = "Введите логин";
      ok = false;
    } else if (!loginRegex.test(login)) {
      newErrors.login = "Логин 3–32 символа. Латиница, цифры, . _ -";
      ok = false;
    }

    const passwordRegex =
      /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

    if (!password.trim()) {
      newErrors.password = "Введите пароль";
      ok = false;
    } else if (!passwordRegex.test(password)) {
      newErrors.password =
        "Пароль ≥ 8 символов, минимум одна заглавная, строчная, цифра и спецсимвол";
      ok = false;
    }

    setErrors(newErrors);
    return ok;
  }

  async function register() {
    setMsg("");

    if (!validate()) return;

    try {
      const baseUrl =
        (process.env.REACT_APP_API_URL as string | undefined) ||
        "http://localhost:8000";

      const response = await fetch(`${baseUrl}/api/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login, password })
      });

      const text = await response.text();
      let serverMessage = text;

      try {
        const data = JSON.parse(text);
        if (data && typeof data.message === "string") {
          serverMessage = data.message;
        }
      } catch {
        // not JSON – оставляем как есть
      }

      if (response.status === 422) {
        setMsg("Ошибка валидации на сервере");
      } else if (response.status === 409) {
        setMsg("Такой логин уже существует");
      } else {
        setMsg(serverMessage);
      } 
    } catch (err) {
      setMsg("Ошибка подключения к серверу");
    }
  }

  async function loginUser() {
    setMsg("");
    setProfileInfo("");

    if (!validate()) return;

    try {
      const baseUrl =
        (process.env.REACT_APP_API_URL as string | undefined) ||
        "http://localhost:8000";

      const response = await fetch(`${baseUrl}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login, password })
      });

      const data = await response.json();

      if (!response.ok) {
        setMsg(data?.message || "Ошибка входа");
        return;
      }

      if (data.message === "mfa_required") {
        setMsg("Требуется подтверждение MFA. Запросите код и введите его ниже.");
        setRole(data.role || null);
        return;
      }

      setToken(data.token || null);
      setRole(data.role || null);
      setMsg("Вход выполнен, токен получен");
    } catch {
      setMsg("Ошибка подключения к серверу");
    }
  }

  async function callProtected(path: string, method: string = "GET", body?: any) {
    setProfileInfo("");
    if (!token) {
      setMsg("Сначала выполните вход");
      return;
    }

    try {
      const baseUrl =
        (process.env.REACT_APP_API_URL as string | undefined) ||
        "http://localhost:8000";

      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: body ? JSON.stringify(body) : undefined
      });

      const text = await response.text();
      setProfileInfo(text);
    } catch {
      setMsg("Ошибка подключения к серверу");
    }
  }

  async function changePassword() {
    if (!oldPassword || !newPassword) {
      setMsg("Введите старый и новый пароль");
      return;
    }
    await callProtected("/api/change-password", "POST", {
      old_password: oldPassword,
      new_password: newPassword
    });
  }

  async function mfaRequest() {
    setMsg("");
    try {
      const baseUrl =
        (process.env.REACT_APP_API_URL as string | undefined) ||
        "http://localhost:8000";

      const response = await fetch(`${baseUrl}/api/mfa/request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login: mfaLogin })
      });
      const text = await response.text();
      setMsg(text);
    } catch {
      setMsg("Ошибка подключения к серверу");
    }
  }

  async function mfaVerify() {
    setMsg("");
    try {
      const baseUrl =
        (process.env.REACT_APP_API_URL as string | undefined) ||
        "http://localhost:8000";

      const response = await fetch(`${baseUrl}/api/mfa/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login: mfaLogin, code: mfaCode })
      });
      const data = await response.json();

      if (!response.ok) {
        setMsg(data?.message || "Ошибка MFA");
        return;
      }

      setToken(data.token || null);
      setRole(data.role || null);
      setMsg("MFA подтверждена, токен получен");
    } catch {
      setMsg("Ошибка подключения к серверу");
    }
  }

  const inputStyle = (isError: boolean) => ({
    padding: "14px",
    width: "320px",
    border: "1px solid",
    borderColor: isError ? "#ff4d4d" : "#ccc",
    borderRadius: "8px",
    outline: "none",
    marginBottom: "6px",
    fontSize: "16px"
  });

  const errorStyle = {
    color: "#ff4d4d",
    fontSize: "14px",
    marginBottom: "10px",
    minHeight: "18px"
  };

  const tabButtonStyle = (isActive: boolean) => ({
    padding: "10px 16px",
    borderRadius: "999px",
    border: "none",
    cursor: "pointer",
    fontSize: "14px",
    background: isActive ? "#4a90e2" : "#ecf0f1",
    color: isActive ? "white" : "#2c3e50"
  });

  const sectionTitleStyle = {
    marginTop: "10px",
    marginBottom: "10px",
    alignSelf: "flex-start" as const
  };

  return (
    <div
      style={{
        display: "flex",
        justifyContent: "center",
        alignItems: "center",
        height: "100vh",
        background: "#f5f6fa",
        fontFamily: "Arial"
      }}
    >
      <div
        style={{
          background: "white",
          padding: "30px",
          borderRadius: "12px",
          width: "640px",
          boxShadow: "0 4px 20px rgba(0,0,0,0.1)",
          display: "flex",
          flexDirection: "column",
          gap: "16px"
        }}
      >
        <h2 style={{ marginBottom: "4px" }}>Прототип аутентификации и авторизации</h2>

        <div style={{ fontSize: "13px", color: "#7f8c8d" }}>
          Используйте вкладки сверху: сначала «Инструкция», затем «Регистрация» →
          «Вход» → «Защищённые запросы» и при необходимости «MFA».
        </div>

        <div
          style={{
            display: "flex",
            gap: "8px",
            alignSelf: "stretch",
            justifyContent: "center",
            marginTop: "8px",
            marginBottom: "4px"
          }}
        >
          <button
            style={tabButtonStyle(activeTab === "guide")}
            onClick={() => setActiveTab("guide")}
          >
            Инструкция
          </button>
          <button
            style={tabButtonStyle(activeTab === "register")}
            onClick={() => setActiveTab("register")}
          >
            Регистрация
          </button>
          <button
            style={tabButtonStyle(activeTab === "login")}
            onClick={() => setActiveTab("login")}
          >
            Вход и токен
          </button>
          <button
            style={tabButtonStyle(activeTab === "protected")}
            onClick={() => setActiveTab("protected")}
          >
            Защищённые
          </button>
          <button
            style={tabButtonStyle(activeTab === "mfa")}
            onClick={() => setActiveTab("mfa")}
          >
            MFA
          </button>
        </div>

        <div
          style={{
            alignSelf: "stretch",
            borderRadius: "10px",
            border: "1px solid #ecf0f1",
            padding: "16px",
            minHeight: "260px",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            background: "#fafafa"
          }}
        >
          {/* ВКЛАДКА: ИНСТРУКЦИЯ */}
          {activeTab === "guide" && (
            <div style={{ width: "100%", fontSize: "14px", lineHeight: 1.5 }}>
              <h3 style={sectionTitleStyle}>Как пользоваться приложением</h3>
              <ol style={{ paddingLeft: "18px" }}>
                <li>
                  Перейдите во вкладку <b>«Регистрация»</b> и создайте пользователя.
                  Первый зарегистрированный пользователь получит роль <b>admin</b>.
                </li>
                <li>
                  Затем откройте вкладку <b>«Вход и токен»</b>, введите логин и пароль и
                  нажмите кнопку входа. При успешном входе сверху появится сокращённый
                  токен и ваша роль.
                </li>
                <li>
                  Перейдите во вкладку <b>«Защищённые»</b> и протестируйте запросы:
                  профиль пользователя (<code>/api/me</code>), админ‑ресурс (
                  <code>/api/admin</code>) и смену пароля.
                </li>
                <li>
                  Для проверки многофакторной аутентификации откройте вкладку{" "}
                  <b>«MFA»</b>. Там можно запросить одноразовый код и подтвердить его,
                  чтобы получить токен.
                </li>
              </ol>
              <p>
                Состояние токена и роли отображается под заголовком приложения. Все
                защищённые запросы автоматически отправляют токен в заголовке{" "}
                <code>Authorization</code>.
              </p>
            </div>
          )}

          {/* ВКЛАДКА: РЕГИСТРАЦИЯ */}
          {activeTab === "register" && (
            <div style={{ width: "100%", display: "flex", flexDirection: "column", alignItems: "center" }}>
              <h3 style={sectionTitleStyle}>Регистрация нового пользователя</h3>
              <p style={{ fontSize: "13px", color: "#7f8c8d", alignSelf: "flex-start" }}>
                Введите логин и пароль. Логин 3–32 символа (латиница, цифры, . _ -).
                Пароль должен быть сложным (минимум 8 символов, заглавная и строчная
                буквы, цифра и спецсимвол).
              </p>

              <input
                placeholder="Логин"
                value={login}
                onChange={e => setLogin(e.target.value)}
                style={inputStyle(!!errors.login)}
              />
              <div style={errorStyle}>{errors.login}</div>

              <input
                placeholder="Пароль"
                type="password"
                value={password}
                onChange={e => {
                  setPassword(e.target.value);
                  checkPasswordStrength(e.target.value);
                }}
                style={inputStyle(!!errors.password)}
              />

              {password.length > 0 && (
                <div
                  style={{
                    width: "320px",
                    textAlign: "left",
                    color: strength.color,
                    fontSize: "14px",
                    marginBottom: "8px"
                  }}
                >
                  Сложность пароля — {strength.level}
                </div>
              )}

              <div style={errorStyle}>{errors.password}</div>

              <button
                onClick={register}
                style={{
                  padding: "14px",
                  width: "320px",
                  background: "#4a90e2",
                  color: "white",
                  border: "none",
                  borderRadius: "8px",
                  cursor: "pointer",
                  fontSize: "16px",
                  marginTop: "12px"
                }}
              >
                Зарегистрироваться
              </button>
            </div>
          )}

          {/* ВКЛАДКА: ВХОД */}
          {activeTab === "login" && (
            <div style={{ width: "100%", display: "flex", flexDirection: "column", alignItems: "center" }}>
              <h3 style={sectionTitleStyle}>Вход и получение токена</h3>
              <p style={{ fontSize: "13px", color: "#7f8c8d", alignSelf: "flex-start" }}>
                Введите логин и пароль зарегистрированного пользователя. При успешном
                входе приложение запомнит токен и роль, и вы сможете вызывать
                защищённые методы.
              </p>

              <input
                placeholder="Логин"
                value={login}
                onChange={e => setLogin(e.target.value)}
                style={inputStyle(false)}
              />

              <input
                placeholder="Пароль"
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                style={inputStyle(false)}
              />

              <button
                onClick={loginUser}
                style={{
                  padding: "12px",
                  width: "320px",
                  background: "#20bf6b",
                  color: "white",
                  border: "none",
                  borderRadius: "8px",
                  cursor: "pointer",
                  fontSize: "16px",
                  marginTop: "12px"
                }}
              >
                Войти (получить токен)
              </button>

              <div style={{ fontSize: "13px", marginTop: "10px", color: "#7f8c8d" }}>
                Текущий токен: {token ? `${token.slice(0, 10)}...` : "нет"}; роль:{" "}
                {role || "-"}
              </div>
            </div>
          )}

          {/* ВКЛАДКА: ЗАЩИЩЁННЫЕ */}
          {activeTab === "protected" && (
            <div style={{ width: "100%", display: "flex", flexDirection: "column", alignItems: "center" }}>
              <h3 style={sectionTitleStyle}>Защищённые запросы и роли</h3>
              <p style={{ fontSize: "13px", color: "#7f8c8d", alignSelf: "flex-start" }}>
                Эти действия требуют действующий токен. Перед тестированием обязательно
                войдите во вкладке «Вход и токен».
              </p>

              <button
                onClick={() => callProtected("/api/me")}
                style={{
                  padding: "10px",
                  width: "320px",
                  background: "#34495e",
                  color: "white",
                  border: "none",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontSize: "14px",
                  marginBottom: "6px"
                }}
              >
                Получить профиль (/api/me)
              </button>

              <button
                onClick={() => callProtected("/api/admin")}
                style={{
                  padding: "10px",
                  width: "320px",
                  background: "#8e44ad",
                  color: "white",
                  border: "none",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontSize: "14px",
                  marginBottom: "12px"
                }}
              >
                Админ ресурс (/api/admin)
              </button>

              <div style={{ alignSelf: "flex-start" }}>
                <div style={{ fontSize: "14px", marginBottom: "4px" }}>Сменить пароль</div>
                <p style={{ fontSize: "13px", color: "#7f8c8d" }}>
                  Введите старый пароль и новый. Новый пароль должен соответствовать тем
                  же правилам сложности, что и при регистрации.
                </p>
              </div>

              <input
                placeholder="Старый пароль"
                type="password"
                value={oldPassword}
                onChange={e => setOldPassword(e.target.value)}
                style={inputStyle(false)}
              />
              <input
                placeholder="Новый пароль"
                type="password"
                value={newPassword}
                onChange={e => setNewPassword(e.target.value)}
                style={inputStyle(false)}
              />
              <button
                onClick={changePassword}
                style={{
                  padding: "10px",
                  width: "320px",
                  background: "#e67e22",
                  color: "white",
                  border: "none",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontSize: "14px"
                }}
              >
                Сменить пароль
              </button>
            </div>
          )}

          {/* ВКЛАДКА: MFA */}
          {activeTab === "mfa" && (
            <div style={{ width: "100%", display: "flex", flexDirection: "column", alignItems: "center" }}>
              <h3 style={sectionTitleStyle}>Многофакторная аутентификация (MFA)</h3>
              <p style={{ fontSize: "13px", color: "#7f8c8d", alignSelf: "flex-start" }}>
                Шаг 1: запросите MFA‑код для указанного логина. Шаг 2: посмотрите код в
                логах backend‑сервера. Шаг 3: введите код ниже и подтвердите, чтобы
                получить токен.
              </p>

              <input
                placeholder="Логин для MFA"
                value={mfaLogin}
                onChange={e => setMfaLogin(e.target.value)}
                style={inputStyle(false)}
              />
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                <button
                  onClick={mfaRequest}
                  style={{
                    padding: "10px",
                    width: "320px",
                    background: "#2d98da",
                    color: "white",
                    border: "none",
                    borderRadius: "6px",
                    cursor: "pointer",
                    fontSize: "14px"
                  }}
                >
                  Запросить MFA-код
                </button>

                <input
                  placeholder="Код MFA"
                  value={mfaCode}
                  onChange={e => setMfaCode(e.target.value)}
                  style={inputStyle(false)}
                />
                <button
                  onClick={mfaVerify}
                  style={{
                    padding: "10px",
                    width: "320px",
                    background: "#0fb9b1",
                    color: "white",
                    border: "none",
                    borderRadius: "6px",
                    cursor: "pointer",
                    fontSize: "14px"
                  }}
                >
                  Подтвердить MFA и получить токен
                </button>
              </div>
            </div>
          )}
        </div>

        <div style={{ marginTop: "8px", minHeight: "22px", alignSelf: "stretch" }}>{msg}</div>

        {profileInfo && (
          <pre
            style={{
              marginTop: "4px",
              maxHeight: "160px",
              overflow: "auto",
              width: "100%",
              background: "#f0f0f0",
              padding: "10px",
              borderRadius: "8px",
              fontSize: "12px"
            }}
          >
            {profileInfo}
          </pre>
        )}
      </div>
    </div>
  );
}

export default App;