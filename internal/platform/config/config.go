package config

import (
	"fmt"
	"net/url"
	"time"

	"github.com/joho/godotenv"
	"go-simpler.org/env"
)

type S3Config struct {
	// Endpoint is the S3 API's URL; its scheme decides HTTP or HTTPS, such as
	// https://fsn1.your-objectstorage.com or http://localhost:8333.
	Endpoint  string `env:"ENDPOINT,required"`
	Bucket    string `env:"BUCKET,required"`
	AccessKey string `env:"ACCESS_KEY,required"`
	SecretKey string `env:"SECRET_KEY,required"`
	Region    string `env:"REGION" default:"us-east-1"`
}

type Config struct {
	Port        string   `env:"SERVER_PORT" default:"8080"`
	DatabaseURL string   `env:"DATABASE_URL,required"`
	S3          S3Config `env:"S3"`
	MaxFileSize int64    `env:"MAX_FILE_SIZE" default:"1073741824"`
	// MaxStoredBytes caps what all secrets together may take up in storage,
	// so that anonymous uploads cannot fill the bucket (and its bill). A new
	// upload past it is refused for now. 0 means no cap.
	MaxStoredBytes  int64         `env:"MAX_STORED_BYTES" default:"0"`
	CleanupInterval time.Duration `env:"CLEANUP_INTERVAL" default:"1m"`
	AllowedOrigins  string        `env:"ALLOWED_ORIGINS"`
	MetricsToken    string        `env:"METRICS_TOKEN"`
	// TrustedProxies is a comma-separated list of IPs or CIDRs of reverse
	// proxies whose X-Forwarded-For headers may be trusted for client IP
	// resolution. When empty, forwarding headers are ignored entirely.
	TrustedProxies string `env:"TRUSTED_PROXIES"`
	// RateLimitMultiplier raises every rate limit by this factor, for test
	// environments that send more requests from one address than a visitor
	// would. It is read once at startup and never from a request; production
	// leaves it at 1.
	RateLimitMultiplier int `env:"RATE_LIMIT_MULTIPLIER" default:"1"`
	// UploadBudgetBytes is how many bytes one client address may declare for
	// new uploads at once, per server instance, and
	// UploadBudgetRefillBytesPerHour how many it gets back every hour; both
	// are raised by RateLimitMultiplier like the rate limits. The first must be
	// at least MaxFileSize, or the largest upload could never start; 0 turns
	// the budget off.
	UploadBudgetBytes              int64 `env:"UPLOAD_BUDGET_BYTES" default:"4294967296"`
	UploadBudgetRefillBytesPerHour int64 `env:"UPLOAD_BUDGET_REFILL_BYTES_PER_HOUR" default:"1073741824"`
}

func Load() (Config, error) {
	_ = godotenv.Load() // ignore missing .env
	var cfg Config
	if err := env.Load(&cfg, &env.Options{NameSep: "_"}); err != nil {
		return Config{}, err
	}
	if cfg.RateLimitMultiplier < 1 {
		return Config{}, fmt.Errorf("RATE_LIMIT_MULTIPLIER must be a whole number of at least 1, got %d", cfg.RateLimitMultiplier)
	}
	if cfg.UploadBudgetBytes < 0 || (cfg.UploadBudgetBytes > 0 && cfg.UploadBudgetBytes < cfg.MaxFileSize) {
		return Config{}, fmt.Errorf("UPLOAD_BUDGET_BYTES must be 0 or at least MAX_FILE_SIZE (%d), got %d", cfg.MaxFileSize, cfg.UploadBudgetBytes)
	}
	if cfg.UploadBudgetBytes > 0 && cfg.UploadBudgetRefillBytesPerHour <= 0 {
		return Config{}, fmt.Errorf("UPLOAD_BUDGET_REFILL_BYTES_PER_HOUR must be positive, got %d", cfg.UploadBudgetRefillBytesPerHour)
	}
	if u, err := url.Parse(cfg.S3.Endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, fmt.Errorf("S3_ENDPOINT must be a URL starting with http:// or https://, got %q", cfg.S3.Endpoint)
	}
	return cfg, nil
}
