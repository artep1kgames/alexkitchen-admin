package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var dbPool *pgxpool.Pool

type seedProduct struct {
	ID                string   `json:"id"`
	Section           string   `json:"section"`
	Category          string   `json:"category"`
	Name              string   `json:"name"`
	Price             float64  `json:"price"`
	PriceUnit         *string  `json:"price_unit"`
	Stock             *float64 `json:"stock"`
	StockUnit         *string  `json:"stock_unit"`
	Active            bool     `json:"active"`
	Status            *string  `json:"status"`
	LowStockThreshold *float64 `json:"low_stock_threshold"`
	Description       *string  `json:"description"`
	Image             *string  `json:"image"`
	Sort              *int     `json:"sort"`
}

func initDB() {
	url := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if url == "" {
		log.Fatal("DATABASE_URL не задан")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		log.Fatalf("Некорректный DATABASE_URL: %v", err)
	}
	dbPool, err = pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("Не удалось создать пул PostgreSQL: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := dbPool.Ping(ctx); err != nil {
		log.Fatalf("PostgreSQL недоступен: %v", err)
	}

	const schema = `
	CREATE TABLE IF NOT EXISTS products (
		id text PRIMARY KEY,
		section text NOT NULL,
		category text NOT NULL,
		name text NOT NULL,
		price numeric(12,2) NOT NULL,
		price_unit text,
		stock numeric(12,3),
		stock_unit text,
		active boolean NOT NULL DEFAULT true,
		status text,
		low_stock_threshold numeric(12,3),
		description text,
		image text,
		sort integer
	);
	CREATE TABLE IF NOT EXISTS cart_reservations (
		id bigserial PRIMARY KEY,
		cart_token text NOT NULL,
		product_id text NOT NULL REFERENCES products(id),
		quantity numeric(12,3) NOT NULL CHECK (quantity > 0),
		status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','confirmed','converted','released','expired')),
		order_id text,
		created_at timestamptz NOT NULL DEFAULT now(),
		updated_at timestamptz NOT NULL DEFAULT now(),
		expires_at timestamptz NOT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_cart_reservations_active_cart_product ON cart_reservations(cart_token,product_id) WHERE status='active';
	CREATE INDEX IF NOT EXISTS idx_cart_reservations_product_active ON cart_reservations(product_id,expires_at) WHERE status='active';
	CREATE TABLE IF NOT EXISTS product_sections (
		id bigserial PRIMARY KEY,
		name text NOT NULL UNIQUE,
		description text NOT NULL DEFAULT '',
		icon text NOT NULL DEFAULT '📦',
		sort_order integer NOT NULL DEFAULT 0,
		active boolean NOT NULL DEFAULT true
	);
	CREATE TABLE IF NOT EXISTS product_categories (
		id bigserial PRIMARY KEY,
		section_id bigint NOT NULL REFERENCES product_sections(id) ON DELETE CASCADE,
		name text NOT NULL,
		sort_order integer NOT NULL DEFAULT 0,
		active boolean NOT NULL DEFAULT true,
		UNIQUE(section_id,name)
	);
	CREATE TABLE IF NOT EXISTS warehouse_events (
		id bigserial PRIMARY KEY,
		movement_type text NOT NULL CHECK (movement_type IN ('in','out')),
		reason text NOT NULL DEFAULT '',
		created_at timestamptz NOT NULL DEFAULT now()
	);
	CREATE TABLE IF NOT EXISTS warehouse_event_items (
		id bigserial PRIMARY KEY,
		event_id bigint NOT NULL REFERENCES warehouse_events(id) ON DELETE CASCADE,
		product_id text NOT NULL,
		product_name text NOT NULL,
		section text NOT NULL DEFAULT '',
		category text NOT NULL DEFAULT '',
		stock_unit text NOT NULL DEFAULT '',
		quantity numeric(12,3) NOT NULL CHECK (quantity > 0)
	);
	CREATE INDEX IF NOT EXISTS idx_warehouse_events_created_at ON warehouse_events(created_at);
	CREATE INDEX IF NOT EXISTS idx_warehouse_items_event ON warehouse_event_items(event_id);
	CREATE INDEX IF NOT EXISTS idx_warehouse_items_product ON warehouse_event_items(product_id);
	INSERT INTO product_sections(name,sort_order)
	 SELECT section,row_number() OVER (ORDER BY section)-1
	 FROM (SELECT DISTINCT trim(section) AS section FROM products WHERE trim(COALESCE(section,''))<>'') s
	 ON CONFLICT(name) DO NOTHING;
	INSERT INTO product_categories(section_id,name,sort_order)
	 SELECT s.id,p.category,row_number() OVER (PARTITION BY s.id ORDER BY p.category)-1
	 FROM (SELECT DISTINCT trim(section) AS section,trim(category) AS category FROM products WHERE trim(COALESCE(section,''))<>'' AND trim(COALESCE(category,''))<>'') p
	 JOIN product_sections s ON s.name=p.section
	 ON CONFLICT(section_id,name) DO NOTHING;
	`
	if _, err := dbPool.Exec(ctx, schema); err != nil {
		log.Fatalf("Ошибка миграции БД админки: %v", err)
	}
	seedProducts(ctx)
	log.Println("PostgreSQL подключён; схема админки готова")
}

func seedProducts(ctx context.Context) {
	var count int
	if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM products`).Scan(&count); err != nil {
		log.Fatalf("Не удалось проверить каталог: %v", err)
	}
	if count > 0 {
		return
	}
	data, err := os.ReadFile("products.json")
	if err != nil {
		log.Printf("products.json не найден; каталог пока пуст: %v", err)
		return
	}
	var products []seedProduct
	if err := json.Unmarshal(data, &products); err != nil {
		log.Fatalf("Некорректный products.json: %v", err)
	}
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		log.Fatalf("Не удалось начать импорт каталога: %v", err)
	}
	defer tx.Rollback(ctx)
	for _, p := range products {
		_, err = tx.Exec(ctx, `INSERT INTO products(id,section,category,name,price,price_unit,stock,stock_unit,active,status,low_stock_threshold,description,image,sort) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`, p.ID, p.Section, p.Category, p.Name, p.Price, p.PriceUnit, p.Stock, p.StockUnit, p.Active, p.Status, p.LowStockThreshold, p.Description, p.Image, p.Sort)
		if err != nil {
			log.Fatalf("Ошибка импорта товара %s: %v", p.ID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		log.Fatalf("Не удалось завершить импорт каталога: %v", err)
	}
	// Populate managed sections/categories after the initial product import.
	_, err = dbPool.Exec(ctx, `
		INSERT INTO product_sections(name,sort_order)
		SELECT section,row_number() OVER (ORDER BY section)-1 FROM (SELECT DISTINCT trim(section) section FROM products WHERE trim(COALESCE(section,''))<>'') s ON CONFLICT(name) DO NOTHING;
		INSERT INTO product_categories(section_id,name,sort_order)
		SELECT s.id,p.category,row_number() OVER (PARTITION BY s.id ORDER BY p.category)-1
		FROM (SELECT DISTINCT trim(section) section,trim(category) category FROM products WHERE trim(COALESCE(section,''))<>'' AND trim(COALESCE(category,''))<>'') p
		JOIN product_sections s ON s.name=p.section ON CONFLICT(section_id,name) DO NOTHING;
	`)
	if err != nil {
		log.Fatalf("Не удалось создать разделы и категории: %v", err)
	}
	log.Printf("Импортировано товаров из products.json: %d", len(products))
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https")
}

func main() {
	if err := loadAdminConfig(); err != nil {
		log.Fatal("Ошибка конфигурации администраторов: ", err)
	}
	if err := os.MkdirAll(filepath.Join("static", "products", "uploads"), 0755); err != nil {
		log.Fatalf("Не удалось создать каталог изображений: %v", err)
	}
	initDB()
	defer dbPool.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/admin", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
	mux.HandleFunc("/admin", adminPage)
	mux.HandleFunc("/admin/login", adminLoginHandler)
	mux.HandleFunc("/admin/logout", adminLogoutHandler)
	mux.Handle("/api/admin/products", requireAdmin(adminProductsHandler))
	mux.Handle("/api/admin/products/update", requireAdmin(adminUpdateProductHandler))
	mux.Handle("/api/admin/products/delete", requireAdmin(adminDeleteProductHandler))
	mux.Handle("/api/admin/products/create", requireAdmin(adminCreateProductHandler))
	mux.Handle("/api/admin/products/upload-image", requireAdmin(adminUploadProductImageHandler))
	mux.Handle("/api/admin/products/bulk-update", requireAdmin(adminBulkUpdateProductsHandler))
	mux.Handle("/api/admin/catalog/structure", requireAdmin(adminCatalogStructureHandler))
	mux.HandleFunc("/api/catalog/structure", catalogStructureHandler)
	mux.Handle("/api/admin/warehouse/movement", requireAdmin(adminWarehouseMovementHandler))
	mux.Handle("/api/admin/warehouse/report", requireAdmin(adminWarehouseReportHandler))
	mux.Handle("/api/admin/warehouse/day", requireAdmin(adminWarehouseDayHandler))
	mux.HandleFunc("/api/admin/max-visibility", adminMaxVisibilityHandler)

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8081"
	}
	log.Printf("admin panel started on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
