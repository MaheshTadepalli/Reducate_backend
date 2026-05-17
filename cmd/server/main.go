package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"reducate/internal/auth"
	"reducate/internal/database"
	"reducate/internal/handlers"
	"reducate/internal/middleware"
)

func main() {
	cfg := configFromEnv()

	store, err := database.Open(cfg.DatabasePath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer store.Close()

	if err := store.Migrate(); err != nil {
		log.Fatalf("migrate database: %v", err)
	}

	authService := auth.NewService(cfg.JWTSecret, 24*time.Hour)
	api := handlers.New(store, authService)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /signup", api.Signup)
	mux.HandleFunc("POST /login", api.Login)
	mux.Handle("GET /profile", middleware.RequireAuth(authService, http.HandlerFunc(api.Profile)))
	mux.Handle("GET /users", middleware.RequireAuth(authService, middleware.RequireRole("admin", http.HandlerFunc(api.Users))))
	mux.Handle("/", http.FileServer(http.Dir("web")))

	server := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           middleware.LogRequests(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("server running on http://localhost:%s", cfg.Port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}

type config struct {
	Port         string
	DatabasePath string
	JWTSecret    string
}

func configFromEnv() config {
	cfg := config{
		Port:         getEnv("PORT", "8080"),
		DatabasePath: getEnv("DATABASE_PATH", "auth.db"),
		JWTSecret:    getEnv("JWT_SECRET", "change-this-secret-before-production"),
	}

	if cfg.JWTSecret == "change-this-secret-before-production" {
		log.Println("warning: using default JWT_SECRET; set a strong secret for production")
	}

	return cfg
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
