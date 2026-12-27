package handler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
)

type trialEnv struct {
	t       *testing.T
	store   *store.Store
	router  *gin.Engine
	key     ed25519.PrivateKey
	product *model.Product
	// now is the service clock; tests move it instead of waiting.
	now time.Time
}

func newTrialEnv(t *testing.T, productType string) *trialEnv {
	t.Helper()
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
	ctx := context.Background()
	id := store.NewID()
	e := &trialEnv{
		t: t, store: s, now: time.Now().UTC().Truncate(time.Second),
		key:     ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)),
		product: &model.Product{ID: id, Name: "Trial", Slug: "trial-" + id, Type: productType},
	}
	if err := s.CreateProduct(ctx, e.product); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.DB.NewRaw("DELETE FROM plans WHERE product_id = ?", id).Exec(ctx)
		_, _ = s.DB.NewRaw("DELETE FROM products WHERE id = ?", id).Exec(ctx)
	})

	svc := service.NewLicenseServiceWithConfig(s, e.key, slog.New(slog.DiscardHandler), nil, nil,
		service.LicenseTokenConfig{
			// Both must leave a trial token alone: it lasts exactly as
			// long as the trial.
			TTL: time.Hour, GracePeriod: 72 * time.Hour,
			Issuer: "https://keygate.test", PolicyVersion: 1,
			Now: func() time.Time { return e.now },
		})
	gin.SetMode(gin.TestMode)
	e.router = gin.New()
	e.router.POST("/license/trial", NewLicenseHandler(svc).StartTrial)
	admin := &AdminHandler{Store: s}
	e.router.POST("/admin/plans", admin.CreatePlan)
	e.router.PUT("/admin/plans/:id", admin.UpdatePlan)
	return e
}

type trialReply struct {
	Data struct {
		ID         string    `json:"id"`
		Status     string    `json:"status"`
		TrialID    string    `json:"trial_id"`
		StartedAt  time.Time `json:"started_at"`
		ValidUntil time.Time `json:"valid_until"`
		Token      string    `json:"token"`
	} `json:"data"`
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
}

func (e *trialEnv) send(method, path string, body map[string]any) (int, trialReply) {
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(raw)))
	var out trialReply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		e.t.Errorf("%s %s: %v: %s", method, path, err, w.Body.String())
	}
	return w.Code, out
}

func (e *trialEnv) createPlan(slug string, extra map[string]any) (int, trialReply) {
	body := map[string]any{
		"product_id": e.product.ID, "name": slug, "slug": slug,
		"license_type": "trial", "trial_days": 7, "anonymous_trial": true,
	}
	for k, v := range extra {
		body[k] = v
	}
	return e.send(http.MethodPost, "/admin/plans", body)
}

func (e *trialEnv) mustCreatePlan(slug string, extra map[string]any) string {
	e.t.Helper()
	code, r := e.createPlan(slug, extra)
	if code != http.StatusCreated {
		e.t.Fatalf("create plan: %d %+v", code, r.Error)
	}
	return r.Data.ID
}

func (e *trialEnv) start(device string) (int, trialReply) {
	return e.send(http.MethodPost, "/license/trial",
		map[string]any{"product_id": e.product.ID, "identifier": device})
}

func TestDeviceTrialIsGivenOncePerDevice(t *testing.T) {
	e := newTrialEnv(t, "desktop")
	planID := e.mustCreatePlan("trial", nil)
	started := e.now

	code, first := e.start("mac-1")
	if code != http.StatusOK || first.Data.Status != "trialing" {
		t.Fatalf("first launch: %d %+v", code, first)
	}
	wantEnd := started.Add(7 * 24 * time.Hour)
	if !first.Data.ValidUntil.Equal(wantEnd) {
		t.Fatalf("valid_until = %v, want %v", first.Data.ValidUntil, wantEnd)
	}
	keys := map[string]ed25519.PublicKey{license.KeyID(license.PublicKey(e.key)): license.PublicKey(e.key)}
	tok, err := license.VerifyWithKeySet(first.Data.Token, keys, license.VerifyOptions{
		Now: started, Issuer: "https://keygate.test", ProductID: e.product.ID,
		Identifier: "mac-1", MinPolicyVersion: 1,
	})
	if err != nil {
		t.Fatalf("client rejects the token: %v", err)
	}
	if tok.ExpiresAt != wantEnd.Unix() || tok.ValidUntil != wantEnd.Unix() || tok.GraceDays != 0 || tok.Status != "trialing" {
		t.Fatalf("token does not last exactly as long as the trial: %+v", tok)
	}

	// Reinstalled on day 3, after the trial was made longer: same dates.
	e.send(http.MethodPut, "/admin/plans/"+planID, map[string]any{"trial_days": 30})
	e.now = started.Add(3 * 24 * time.Hour)
	_, again := e.start(" mac-1 ")
	if again.Data.TrialID != first.Data.TrialID || !again.Data.ValidUntil.Equal(wantEnd) ||
		!again.Data.StartedAt.Equal(started) || again.Data.Token == "" {
		t.Fatalf("reinstall got another trial: %+v", again)
	}

	// Over: the original date, and nothing to run on.
	e.now = wantEnd
	code, over := e.start("mac-1")
	if code != http.StatusOK || over.Data.Status != "expired" || over.Data.Token != "" ||
		!over.Data.ValidUntil.Equal(wantEnd) {
		t.Fatalf("ended trial: %d %+v", code, over)
	}

	// Replacing the plan does not start it again; another device has its own.
	if err := e.store.DeletePlan(context.Background(), planID); err != nil {
		t.Fatal(err)
	}
	e.mustCreatePlan("trial-2", nil)
	if _, r := e.start("mac-1"); r.Data.Status != "expired" {
		t.Fatalf("new plan restarted the trial: %+v", r)
	}
	if _, r := e.start("mac-2"); r.Data.Status != "trialing" {
		t.Fatalf("second device: %+v", r)
	}
}

func TestDeviceTrialConcurrentFirstLaunches(t *testing.T) {
	e := newTrialEnv(t, "desktop")
	e.mustCreatePlan("trial", nil)
	ids := make([]string, 10)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			_, r := e.start("mac")
			ids[i] = r.Data.TrialID
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id == "" || id != ids[0] {
			t.Fatalf("launches disagree: %v", ids)
		}
	}
}

func TestDeviceTrialNeedsAnOptedInActivePlan(t *testing.T) {
	e := newTrialEnv(t, "desktop")
	unavailable := func(when string) {
		t.Helper()
		if code, r := e.start("mac"); code != http.StatusNotFound || r.Error.Code != "TRIAL_NOT_AVAILABLE" {
			t.Fatalf("%s: %d %+v", when, code, r)
		}
	}
	unavailable("no plan")
	id := e.mustCreatePlan("trial", map[string]any{"anonymous_trial": false})
	unavailable("ordinary trial plan")
	e.send(http.MethodPut, "/admin/plans/"+id, map[string]any{"anonymous_trial": true, "active": false})
	unavailable("inactive plan")
	e.send(http.MethodPut, "/admin/plans/"+id, map[string]any{"active": true})
	if code, r := e.start("mac"); code != http.StatusOK {
		t.Fatalf("enabled plan: %d %+v", code, r)
	}
	for _, device := range []string{"", "   ", strings.Repeat("x", maxIdentifierLen+1)} {
		if code, _ := e.start(device); code != http.StatusBadRequest {
			t.Fatalf("identifier %q: %d", device, code)
		}
	}
}

func TestAnonymousTrialPlanValidation(t *testing.T) {
	e := newTrialEnv(t, "desktop")
	for name, extra := range map[string]map[string]any{
		"not a trial": {"license_type": "perpetual"},
		"no days":     {"trial_days": 0},
	} {
		if code, _ := e.createPlan("bad", extra); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	id := e.mustCreatePlan("trial", nil)
	if code, _ := e.send(http.MethodPut, "/admin/plans/"+id, map[string]any{"license_type": "perpetual"}); code != http.StatusBadRequest {
		t.Errorf("flag left on a perpetual plan: %d", code)
	}
	if code, r := e.createPlan("second", nil); code != http.StatusConflict || r.Error.Code != "ANONYMOUS_TRIAL_TAKEN" {
		t.Errorf("second anonymous plan: %d %+v", code, r)
	}
	other := e.mustCreatePlan("other", map[string]any{"anonymous_trial": false})
	if code, r := e.send(http.MethodPut, "/admin/plans/"+other, map[string]any{"anonymous_trial": true}); code != http.StatusConflict || r.Error.Code != "ANONYMOUS_TRIAL_TAKEN" {
		t.Errorf("enabling a second one: %d %+v", code, r)
	}

	saas := newTrialEnv(t, "saas")
	if code, _ := saas.createPlan("trial", nil); code != http.StatusBadRequest {
		t.Errorf("saas product: %d", code)
	}
}
