
import { useState } from "react";

function App() {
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
          width: "380px",
          boxShadow: "0 4px 20px rgba(0,0,0,0.1)",
          display: "flex",
          flexDirection: "column",
          alignItems: "center"
        }}
      >
        <h2 style={{ marginBottom: "20px" }}>Регистрация</h2>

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

        <div style={{ marginTop: "18px", minHeight: "22px" }}>{msg}</div>
      </div>
    </div>
  );
}

export default App;