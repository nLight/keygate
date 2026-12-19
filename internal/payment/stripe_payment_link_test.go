package payment

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

// setupPaymentLinkTest gives the test plan a Stripe price and returns it,
// so sessions selling that price resolve to the plan.
func setupPaymentLinkTest(t *testing.T, fake *fakeStripe) (*StripeHandler, *store.Store, *model.Plan, string) {
	t.Helper()
	h, s, plan := setupFulfillTestWith(t, fake)
	h.SetWebhookSecret(basilTestSecret)
	price := "price_link_" + plan.Slug
	plan.StripePriceID = price
	if _, err := s.DB.NewUpdate().Model(plan).Column("stripe_price_id").WherePK().Exec(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h, s, plan, price
}

// paymentLinkSession is a checkout.session.completed object the way a
// Stripe Payment Link sends it for a one-time price: no metadata, no
// subscription, no customer_email, the address only in customer_details.
func paymentLinkSession(t *testing.T, sessionID, email, paymentIntent string) []byte {
	t.Helper()
	return paymentLinkSessionWithStatus(t, sessionID, email, paymentIntent, "paid")
}

func paymentLinkSessionWithStatus(t *testing.T, sessionID, email, paymentIntent, paymentStatus string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"id": sessionID, "object": "checkout.session",
		"mode": "payment", "status": "complete", "payment_status": paymentStatus,
		"customer": nil, "customer_email": nil,
		"customer_details": map[string]any{"email": email},
		"payment_intent":   paymentIntent,
		"payment_link":     "plink_test",
		"metadata":         map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A Payment Link purchase carries no plan_id: the plan comes from the price
// it sold, the buyer from customer_details, and the buyer becomes a
// customer with a lower-cased address the portal can find.
func TestPaymentLinkPurchaseIssuesLicense(t *testing.T) {
	sessionID := "cs_link_ok"
	fake := &fakeStripe{lineItemPrices: map[string][]string{}}
	h, s, plan, price := setupPaymentLinkTest(t, fake)
	sessionID += "_" + plan.Slug
	fake.lineItemPrices[sessionID] = []string{price}
	email := "link-" + plan.Slug + "@example.com"

	deliverEvent(t, h, "checkout.session.completed",
		paymentLinkSession(t, sessionID, "  Link-"+plan.Slug+"@Example.COM ", "pi_link_"+plan.Slug))

	lics := licensesFor(t, s, email, plan.ProductID)
	if len(lics) != 1 {
		t.Fatalf("got %d licenses, want 1", len(lics))
	}
	lic := lics[0]
	if lic.PlanID != plan.ID {
		t.Errorf("plan = %s, want %s", lic.PlanID, plan.ID)
	}
	if lic.StripePaymentIntentID != "pi_link_"+plan.Slug {
		t.Errorf("payment intent = %q", lic.StripePaymentIntentID)
	}
	user, err := s.FindUserByEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("buyer has no customer record: %v", err)
	}
	if lic.UserID != user.ID {
		t.Errorf("license user = %q, want %q", lic.UserID, user.ID)
	}
}

// When Stripe can't list the session's line items the webhook fails, so
// Stripe redelivers it, and the redelivery issues the license.
func TestPaymentLinkRetriesWhenLineItemsUnavailable(t *testing.T) {
	fake := &fakeStripe{lineItemPrices: map[string][]string{}, lineItemsErr: http.StatusServiceUnavailable}
	h, s, plan, price := setupPaymentLinkTest(t, fake)
	sessionID := "cs_link_retry_" + plan.Slug
	fake.lineItemPrices[sessionID] = []string{price}
	email := "retry-" + plan.Slug + "@example.com"
	object := paymentLinkSession(t, sessionID, email, "pi_retry_"+plan.Slug)

	if code := deliverEventRaw(t, h, "checkout.session.completed", object); code != http.StatusInternalServerError {
		t.Fatalf("status = %d with Stripe down, want 500", code)
	}
	if n := len(licensesFor(t, s, email, plan.ProductID)); n != 0 {
		t.Fatalf("got %d licenses with Stripe down, want 0", n)
	}

	fake.mu.Lock()
	fake.lineItemsErr = 0
	fake.mu.Unlock()
	deliverEvent(t, h, "checkout.session.completed", object)
	if n := len(licensesFor(t, s, email, plan.ProductID)); n != 1 {
		t.Fatalf("got %d licenses after redelivery, want 1", n)
	}
}

// A price no plan carries issues nothing, and is not retried: a
// redelivery could not change the answer.
func TestPaymentLinkUnknownPriceIssuesNothing(t *testing.T) {
	fake := &fakeStripe{lineItemPrices: map[string][]string{}}
	h, s, plan, _ := setupPaymentLinkTest(t, fake)
	sessionID := "cs_link_unknown_" + plan.Slug
	fake.lineItemPrices[sessionID] = []string{"price_not_a_plan_" + plan.Slug}
	email := "unknown-" + plan.Slug + "@example.com"

	deliverEvent(t, h, "checkout.session.completed", paymentLinkSession(t, sessionID, email, "pi_unknown_"+plan.Slug))
	if n := len(licensesFor(t, s, email, plan.ProductID)); n != 0 {
		t.Fatalf("got %d licenses for an unknown price, want 0", n)
	}
}

// A returning customer keeps the name they set: the purchase only makes
// sure a customer record exists.
func TestFulfillCheckoutKeepsExistingCustomerName(t *testing.T) {
	h, s, plan := setupFulfillTest(t)
	ctx := context.Background()
	email := "named-" + plan.Slug + "@example.com"
	if err := s.UpsertUser(ctx, &model.User{Email: email, Name: "Ada"}); err != nil {
		t.Fatal(err)
	}

	if err := h.fulfillCheckout(ctx, email, "", "", "pi_named_"+plan.Slug, checkoutMeta("cs_named_"+plan.Slug, plan.ID), "webhook"); err != nil {
		t.Fatal(err)
	}
	user, err := s.FindUserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if user.Name != "Ada" {
		t.Fatalf("name = %q after purchase, want Ada", user.Name)
	}
	lics := licensesFor(t, s, email, plan.ProductID)
	if len(lics) != 1 || lics[0].UserID != user.ID {
		t.Fatalf("license not linked to the existing customer: %+v", lics)
	}
}

// A delayed payment method completes the session unpaid: no license until
// Stripe reports the payment succeeded.
func TestDelayedPaymentWaitsForAsyncSuccess(t *testing.T) {
	fake := &fakeStripe{lineItemPrices: map[string][]string{}}
	h, s, plan, price := setupPaymentLinkTest(t, fake)
	sessionID := "cs_link_async_" + plan.Slug
	fake.lineItemPrices[sessionID] = []string{price}
	email := "async-" + plan.Slug + "@example.com"
	pi := "pi_async_" + plan.Slug

	deliverEvent(t, h, "checkout.session.completed", paymentLinkSessionWithStatus(t, sessionID, email, pi, "unpaid"))
	if n := len(licensesFor(t, s, email, plan.ProductID)); n != 0 {
		t.Fatalf("got %d licenses before the payment settled, want 0", n)
	}

	deliverEvent(t, h, "checkout.session.async_payment_succeeded", paymentLinkSession(t, sessionID, email, pi))
	if n := len(licensesFor(t, s, email, plan.ProductID)); n != 1 {
		t.Fatalf("got %d licenses after the payment settled, want 1", n)
	}
}
