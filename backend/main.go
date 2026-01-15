package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type User struct {
	ID           uint   `gorm:"primarykey"`
	Login        string `gorm:"uniqueIndex"`
	PasswordHash string
	Role         string    `gorm:"default:user"` // user, admin, ...
	MfaEnabled   bool      `gorm:"default:false"`
	MfaCode      string    // одноразовый код MFA (для простоты сохраняем в БД)
	MfaExpiresAt time.Time // срок действия кода MFA
	CreatedAt    time.Time
}

// Session хранит активный токен аутентификации
type Session struct {
	ID        uint      `gorm:"primarykey"`
	UserID    uint      `gorm:"index"`
	Token     string    `gorm:"uniqueIndex"`
	ExpiresAt time.Time `gorm:"index"`
	CreatedAt time.Time
}

type Req struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

// запрос на смену пароля
type ChangePasswordReq struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// запрос на MFA
type MfaVerifyReq struct {
	Login string `json:"login"`
	Code  string `json:"code"`
}

type LoginResponse struct {
	Message string `json:"message"`
	Token   string `json:"token,omitempty"`
	Role    string `json:"role,omitempty"`
}

func validate(login, password string) error {
	loginRe := regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
	if !loginRe.MatchString(login) {
		return errors.New("invalid login format")
	}

	// password: ≥ 8 символов, минимум 1 заглавная, 1 строчная, 1 цифра, 1 спецсимвол
	if len(password) < 8 {
		return errors.New("password is too weak")
	}

	lowerRe := regexp.MustCompile(`[a-z]`)
	upperRe := regexp.MustCompile(`[A-Z]`)
	digitRe := regexp.MustCompile(`\d`)
	specialRe := regexp.MustCompile(`[^A-Za-z0-9]`)

	if !lowerRe.MatchString(password) ||
		!upperRe.MatchString(password) ||
		!digitRe.MatchString(password) ||
		!specialRe.MatchString(password) {
		return errors.New("password is too weak")
	}
	return nil
}

func loadArgonParams() *argon2id.Params {
	p := argon2id.DefaultParams

	if v := os.Getenv("ARGON2_TIME_COST"); v != "" {
		if iv, err := strconv.Atoi(v); err == nil && iv > 0 {
			p.Iterations = uint32(iv)
		}
	}
	if v := os.Getenv("ARGON2_MEMORY_COST"); v != "" {
		if iv, err := strconv.Atoi(v); err == nil && iv > 0 {
			p.Memory = uint32(iv)
		}
	}
	if v := os.Getenv("ARGON2_PARALLELISM"); v != "" {
		if iv, err := strconv.Atoi(v); err == nil && iv > 0 {
			p.Parallelism = uint8(iv)
		}
	}

	return p
}

// generateToken создаёт криптографически стойкий токен
func generateToken() (string, error) {
	b := make([]byte, 32) // 256 бит
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// AuthContext кладём в контекст сессии
type ctxKey string

const userCtxKey ctxKey = "auth_user"

type AuthContext struct {
	User    *User
	Session *Session
}

// makeAuthMiddleware возвращает chi-middleware, которое проверяет токен
func makeAuthMiddleware(db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				http.Error(w, "missing authorization header", http.StatusUnauthorized)
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				http.Error(w, "invalid authorization header", http.StatusUnauthorized)
				return
			}

			token := parts[1]

			var session Session
			if err := db.Where("token = ?", token).First(&session).Error; err != nil {
				http.Error(w, "invalid or expired token", http.StatusUnauthorized)
				return
			}

			if time.Now().After(session.ExpiresAt) {
				// просроченную сессию можно удалить
				db.Delete(&session)
				http.Error(w, "token expired", http.StatusUnauthorized)
				return
			}

			var user User
			if err := db.First(&user, session.UserID).Error; err != nil {
				http.Error(w, "user not found", http.StatusUnauthorized)
				return
			}

			authCtx := &AuthContext{
				User:    &user,
				Session: &session,
			}

			ctx := context.WithValue(r.Context(), userCtxKey, authCtx)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// getAuth достаёт из контекста текущего пользователя
func getAuth(r *http.Request) (*AuthContext, bool) {
	val := r.Context().Value(userCtxKey)
	if val == nil {
		return nil, false
	}
	auth, ok := val.(*AuthContext)
	return auth, ok
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is not set")
	}

	argonParams := loadArgonParams()

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatal("db connect error:", err)
	}

	// миграции таблиц пользователей и сессий
	if err := db.AutoMigrate(&User{}, &Session{}); err != nil {
		log.Fatal("db migrate error:", err)
	}

	r := chi.NewRouter()
	r.Use(middleware.Logger)

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{
			"http://localhost:3000",
			"http://127.0.0.1:3000",
		},
		AllowedMethods:   []string{"GET", "POST"},
		AllowedHeaders:   []string{"Accept", "Content-Type", "Authorization"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	//new check
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("OK"))
	})

	// регистрация нового пользователя
	r.Post("/api/register", func(w http.ResponseWriter, r *http.Request) {
		var body Req
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		if err := validate(body.Login, body.Password); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			log.Printf("registration validation error for login=%s: %v", body.Login, err)
			return
		}

		var exists User
		if err := db.Where("login = ?", body.Login).First(&exists).Error; err == nil {
			http.Error(w, "user already exists", http.StatusConflict)
			log.Printf("registration conflict for login=%s", body.Login)
			return
		}

		hash, err := argon2id.CreateHash(body.Password, argonParams)
		if err != nil {
			http.Error(w, "hash error", http.StatusInternalServerError)
			return
		}

		// первый пользователь в системе будет администратором
		role := "user"
		var count int64
		db.Model(&User{}).Count(&count)
		if count == 0 {
			role = "admin"
		}

		user := User{
			Login:        body.Login,
			PasswordHash: hash,
			Role:         role,
			CreatedAt:    time.Now(),
		}

		if err := db.Create(&user).Error; err != nil {
			log.Printf("registration db error for login=%s: %v", body.Login, err)
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}

		log.Printf("user registered login=%s", body.Login)

		json.NewEncoder(w).Encode(map[string]string{"message": "пользователь создан"})
	})

	// аутентификация пользователя и создание сессии
	r.Post("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var body Req
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		var user User
		if err := db.Where("login = ?", body.Login).First(&user).Error; err != nil {
			http.Error(w, "invalid login or password", http.StatusUnauthorized)
			return
		}

		ok, err := argon2id.ComparePasswordAndHash(body.Password, user.PasswordHash)
		if err != nil || !ok {
			http.Error(w, "invalid login or password", http.StatusUnauthorized)
			return
		}

		// если включена MFA, не создаём сессию, а просим подтвердить код
		if user.MfaEnabled {
			json.NewEncoder(w).Encode(LoginResponse{
				Message: "mfa_required",
				Role:    user.Role,
			})
			return
		}

		token, err := generateToken()
		if err != nil {
			http.Error(w, "cannot generate token", http.StatusInternalServerError)
			return
		}

		session := Session{
			UserID:    user.ID,
			Token:     token,
			ExpiresAt: time.Now().Add(24 * time.Hour),
			CreatedAt: time.Now(),
		}

		if err := db.Create(&session).Error; err != nil {
			http.Error(w, "cannot create session", http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(LoginResponse{
			Message: "login ok",
			Token:   token,
			Role:    user.Role,
		})
	})

	// запрос MFA-кода (в реальной системе отправляется по SMS/email,
	// здесь просто логируем его в stdout)
	r.Post("/api/mfa/request", func(w http.ResponseWriter, r *http.Request) {
		var body Req
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		var user User
		if err := db.Where("login = ?", body.Login).First(&user).Error; err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		codeBytes := make([]byte, 3)
		if _, err := rand.Read(codeBytes); err != nil {
			http.Error(w, "cannot generate code", http.StatusInternalServerError)
			return
		}
		code := hex.EncodeToString(codeBytes) // шестизначный hex-код

		user.MfaCode = code
		user.MfaExpiresAt = time.Now().Add(5 * time.Minute)
		user.MfaEnabled = true

		if err := db.Save(&user).Error; err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}

		log.Printf("MFA code for %s: %s", user.Login, code)

		json.NewEncoder(w).Encode(map[string]string{"ответ": "mfa code generated"})
	})

	// подтверждение MFA-кода и выдача токена
	r.Post("/api/mfa/verify", func(w http.ResponseWriter, r *http.Request) {
		var body MfaVerifyReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		var user User
		if err := db.Where("login = ?", body.Login).First(&user).Error; err != nil {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}

		if !user.MfaEnabled || user.MfaCode == "" || time.Now().After(user.MfaExpiresAt) {
			http.Error(w, "mfa not valid", http.StatusUnauthorized)
			return
		}

		if body.Code != user.MfaCode {
			http.Error(w, "invalid mfa code", http.StatusUnauthorized)
			return
		}

		// очистим одноразовый код
		user.MfaCode = ""
		if err := db.Save(&user).Error; err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}

		token, err := generateToken()
		if err != nil {
			http.Error(w, "cannot generate token", http.StatusInternalServerError)
			return
		}

		session := Session{
			UserID:    user.ID,
			Token:     token,
			ExpiresAt: time.Now().Add(24 * time.Hour),
			CreatedAt: time.Now(),
		}

		if err := db.Create(&session).Error; err != nil {
			http.Error(w, "cannot create session", http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(LoginResponse{
			Message: "login ok",
			Token:   token,
			Role:    user.Role,
		})
	})

	// защищённые маршруты (аутентификация по токену)
	r.Group(func(pr chi.Router) {
		pr.Use(makeAuthMiddleware(db))

		// информация о текущем пользователе
		pr.Get("/api/me", func(w http.ResponseWriter, r *http.Request) {
			auth, ok := getAuth(r)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			json.NewEncoder(w).Encode(map[string]any{
				"login": auth.User.Login,
				"role":  auth.User.Role,
			})
		})

		// пример авторизации по роли: только администратор
		pr.Get("/api/admin", func(w http.ResponseWriter, r *http.Request) {
			auth, ok := getAuth(r)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if auth.User.Role != "admin" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}

			json.NewEncoder(w).Encode(map[string]string{
				"message": "admin resource",
			})
		})

		// смена пароля с проверкой старого
		pr.Post("/api/change-password", func(w http.ResponseWriter, r *http.Request) {
			auth, ok := getAuth(r)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			var body ChangePasswordReq
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}

			// проверка старого пароля
			okPwd, err := argon2id.ComparePasswordAndHash(body.OldPassword, auth.User.PasswordHash)
			if err != nil || !okPwd {
				http.Error(w, "invalid old password", http.StatusUnauthorized)
				return
			}

			if err := validate(auth.User.Login, body.NewPassword); err != nil {
				http.Error(w, "weak new password", http.StatusUnprocessableEntity)
				return
			}

			newHash, err := argon2id.CreateHash(body.NewPassword, argonParams)
			if err != nil {
				http.Error(w, "hash error", http.StatusInternalServerError)
				return
			}

			auth.User.PasswordHash = newHash

			if err := db.Save(auth.User).Error; err != nil {
				http.Error(w, "db error", http.StatusInternalServerError)
				return
			}

			json.NewEncoder(w).Encode(map[string]string{"message": "password changed"})
		})

		// выход из системы: завершение текущей сессии
		pr.Post("/api/logout", func(w http.ResponseWriter, r *http.Request) {
			auth, ok := getAuth(r)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if err := db.Delete(&Session{}, "id = ?", auth.Session.ID).Error; err != nil {
				http.Error(w, "db error", http.StatusInternalServerError)
				return
			}

			json.NewEncoder(w).Encode(map[string]string{"message": "logged out"})
		})
	})

	log.Println("Server started on :8000")
	http.ListenAndServe("0.0.0.0:8000", r)
}
