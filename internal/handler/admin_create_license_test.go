package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/crypto"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

// A license issued by hand makes its owner a customer right away, the way
// a Stripe purchase does, instead of only on their first sign-in.
func TestCreateLicenseAddsCustomer(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	s, err := store.New(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.RunMigrations("../../db/migrations"); err != nil {
		t.Fatal(err)
	}
	aead, err := crypto.NewAESGCMFromHex(strings.Repeat("ab", crypto.MasterKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	s.LicenseKeyAEAD = aead

	ctx := context.Background()
	const email = "manual-license@example.com"
	cleanup := func() {
		_, _ = s.DB.NewRaw("DELETE FROM audit_logs WHERE entity_id IN (SELECT id FROM licenses WHERE email = ?)", email).Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM subscriptions WHERE license_id IN (SELECT id FROM licenses WHERE email = ?)", email).Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM licenses WHERE email = ?", email).Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM users WHERE email = ?", email).Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM plans WHERE product_id IN (SELECT id FROM products WHERE slug = 'manual-license-product')").Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM products WHERE slug = 'manual-license-product'").Exec(ctx)
	}
	cleanup()
	t.Cleanup(cleanup)

	productID, planID := store.NewID(), store.NewID()
	if _, err := s.DB.NewRaw(
		"INSERT INTO products (id, name, slug, type, created_at) VALUES (?, 'Manual Product', 'manual-license-product', 'desktop', now())",
		productID).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.NewRaw(
		"INSERT INTO plans (id, product_id, name, slug, license_type, max_activations, max_seats, grace_days, active, checkout_id, created_at) VALUES (?, ?, 'Lifetime', 'manual-lifetime', 'perpetual', 3, 0, 7, true, ?, now())",
		planID, productID, store.ShortID()).Exec(ctx); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/admin/licenses", (&AdminHandler{Store: s}).CreateLicense)
	body, _ := json.Marshal(map[string]string{
		"product_id": productID, "plan_id": planID, "email": " Manual-License@Example.com ",
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/licenses", bytes.NewReader(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}

	user, err := s.FindUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("licensee is not a customer: %v", err)
	}
	if user.Role != model.RoleUser {
		t.Errorf("role = %q, want %q", user.Role, model.RoleUser)
	}
	users, _, err := s.ListUsers(ctx, email, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Fatalf("Customers lists %d users for %s, want 1", len(users), email)
	}
	lics, err := s.ListLicensesByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if len(lics) != 1 || lics[0].UserID != user.ID {
		t.Fatalf("license not linked to the customer: %+v", lics)
	}
}
