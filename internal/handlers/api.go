package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"reducate/internal/auth"
	"reducate/internal/database"
	"reducate/internal/middleware"
	"reducate/internal/models"
)

type Handler struct {
	store *database.Store
	auth  auth.Service
}

func New(store *database.Store, authService auth.Service) Handler {
	return Handler{store: store, auth: authService}
}

type signupRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type authResponse struct {
	Token string      `json:"token"`
	User  models.User `json:"user"`
}

func (h Handler) Signup(w http.ResponseWriter, r *http.Request) {
	var req signupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid JSON body"))
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	req.Role = normalizeRole(req.Role)

	if req.Name == "" || req.Email == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, errorBody("name, email and password are required"))
		return
	}
	if !strings.Contains(req.Email, "@") {
		writeJSON(w, http.StatusBadRequest, errorBody("valid email is required"))
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}

	user, err := h.store.CreateUser(req.Name, req.Email, hash, req.Role)
	if err != nil {
		if isUniqueConstraint(err) {
			writeJSON(w, http.StatusConflict, errorBody("email already registered"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errorBody("could not create user"))
		return
	}

	token, err := h.auth.GenerateToken(user.ID, user.Email, user.Role)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("could not create token"))
		return
	}

	writeJSON(w, http.StatusCreated, authResponse{Token: token, User: user})
}

func (h Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid JSON body"))
		return
	}

	user, err := h.store.FindUserByEmail(req.Email)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSON(w, http.StatusUnauthorized, errorBody("invalid email or password"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errorBody("could not login"))
		return
	}

	if !auth.VerifyPassword(req.Password, user.PasswordHash) {
		writeJSON(w, http.StatusUnauthorized, errorBody("invalid email or password"))
		return
	}

	token, err := h.auth.GenerateToken(user.ID, user.Email, user.Role)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("could not create token"))
		return
	}

	writeJSON(w, http.StatusOK, authResponse{Token: token, User: user})
}

func (h Handler) Profile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorBody("missing authentication context"))
		return
	}

	user, err := h.store.FindUserByID(claims.Subject)
	if err != nil {
		writeJSON(w, http.StatusNotFound, errorBody("user not found"))
		return
	}

	writeJSON(w, http.StatusOK, user)
}

func (h Handler) Users(w http.ResponseWriter, r *http.Request) {
	users, err := h.store.AllUsers()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("could not list users"))
		return
	}

	writeJSON(w, http.StatusOK, users)
}

func decodeJSON(r *http.Request, value any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func errorBody(message string) map[string]string {
	return map[string]string{"error": message}
}

func normalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return "admin"
	default:
		return "user"
	}
}

func isUniqueConstraint(err error) bool {
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "unique")
}
