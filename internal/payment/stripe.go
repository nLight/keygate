package payment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stripe/stripe-go/v82"
	portalsession "github.com/stripe/stripe-go/v82/billingportal/session"
	"github.com/stripe/stripe-go/v82/checkout/session"
	stripecustomer "github.com/stripe/stripe-go/v82/customer"
	stripeinvoice "github.com/stripe/stripe-go/v82/invoice"
	"github.com/stripe/stripe-go/v82/invoicepayment"
	stripeprice "github.com/stripe/stripe-go/v82/price"
	"github.com/stripe/stripe-go/v82/subscription"
	"github.com/stripe/stripe-go/v82/subscriptionitem"
	"github.com/stripe/stripe-go/v82/webhook"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

type StripeHandler struct {
	Store         *store.Store
	WebhookSecret string // initial value from config (backward compat)
	BaseURL       string
	Email         *service.EmailService
	WebhookSvc    *service.WebhookService
	// Livemode is the environment this handler is configured for.
	// Every inbound webhook event whose Livemode differs is rejected
	// with 400 — guards against cross-environment delivery (test
	// secret leaking + replay into prod, or vice versa).
	Livemode            bool
	MaxWebhookBodyBytes int64

	mu            sync.RWMutex
	webhookSecret string // runtime-updatable, guarded by mu
}

// GetWebhookSecret returns the current webhook signing secret (thread-safe).
func (h *StripeHandler) GetWebhookSecret() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.webhookSecret
}

// SetWebhookSecret updates the webhook signing secret (thread-safe).
func (h *StripeHandler) SetWebhookSecret(secret string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.webhookSecret = secret
}

// isSameOrigin checks that a URL shares the same scheme+host as BaseURL
// and has no userinfo (to prevent https://evil.com@legit.com bypasses).
func (h *StripeHandler) isSameOrigin(raw string) bool {
	base, err := url.Parse(h.BaseURL)
	if err != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == base.Scheme && u.Host == base.Host && u.User == nil
}

func (h *StripeHandler) CreateCheckoutSession(c *gin.Context) {
	var req struct {
		PriceID    string `json:"price_id" binding:"required"`
		Email      string `json:"email"`
		SuccessURL string `json:"success_url"`
		CancelURL  string `json:"cancel_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "price_id is required")
		return
	}

	plan, err := h.Store.FindPlanByStripePrice(c, req.PriceID)
	if err != nil || plan == nil {
		response.BadRequest(c, "invalid price_id")
		return
	}

	success := h.BaseURL + "/checkout/success?session_id={CHECKOUT_SESSION_ID}"
	if req.SuccessURL != "" && h.isSameOrigin(req.SuccessURL) {
		success = req.SuccessURL
	}
	cancel := h.BaseURL + "/pricing"
	if req.CancelURL != "" && h.isSameOrigin(req.CancelURL) {
		cancel = req.CancelURL
	}

	mode := string(stripe.CheckoutSessionModeSubscription)
	if plan.LicenseType == "perpetual" {
		mode = string(stripe.CheckoutSessionModePayment)
	}

	params := &stripe.CheckoutSessionParams{
		Mode: stripe.String(mode),
		LineItems: []*stripe.CheckoutSessionLineItemParams{
			{Price: stripe.String(req.PriceID), Quantity: stripe.Int64(1)},
		},
		SuccessURL:          stripe.String(success),
		CancelURL:           stripe.String(cancel),
		AllowPromotionCodes: stripe.Bool(true),
	}
	params.Metadata = map[string]string{
		"plan_id":    plan.ID,
		"product_id": plan.ProductID,
	}
	if req.Email != "" {
		params.CustomerEmail = stripe.String(req.Email)
	}

	s, err := session.New(params)
	if err != nil {
		response.Internal(c)
		return
	}
	response.OK(c, gin.H{"url": s.URL, "session_id": s.ID})
}

// CheckoutByPlan handles GET /pay/:checkout_id — looks up plan by checkout_id,
// creates a Stripe Checkout Session, and redirects to Stripe.
func (h *StripeHandler) CheckoutByPlan(c *gin.Context) {
	checkoutID := c.Param("checkout_id")
	if len(checkoutID) != 8 {
		c.String(http.StatusBadRequest, "invalid checkout id")
		return
	}

	plan, err := h.Store.FindPlanByCheckoutID(c, checkoutID)
	if err != nil || plan == nil {
		c.String(http.StatusNotFound, "plan not found")
		return
	}

	if !plan.Active {
		c.String(http.StatusGone, "this plan is no longer available")
		return
	}

	if plan.StripePriceID == "" {
		c.String(http.StatusServiceUnavailable, "payment not configured for this plan")
		return
	}

	// Determine checkout mode from Stripe Price (source of truth, not local config)
	sp, err := stripeprice.Get(plan.StripePriceID, nil)
	if err != nil {
		slog.Error("stripe: failed to fetch price", "price_id", plan.StripePriceID, "error", err)
		c.String(http.StatusServiceUnavailable, "payment configuration error")
		return
	}
	mode := string(stripe.CheckoutSessionModeSubscription)
	if sp.Type == "one_time" {
		mode = string(stripe.CheckoutSessionModePayment)
	}

	params := &stripe.CheckoutSessionParams{
		Mode: stripe.String(mode),
		LineItems: []*stripe.CheckoutSessionLineItemParams{
			{Price: stripe.String(plan.StripePriceID), Quantity: stripe.Int64(1)},
		},
		SuccessURL:          stripe.String(h.BaseURL + "/checkout/success?session_id={CHECKOUT_SESSION_ID}"),
		CancelURL:           stripe.String(h.BaseURL + "/pricing"),
		AllowPromotionCodes: stripe.Bool(true),
	}
	params.Metadata = map[string]string{
		"plan_id":    plan.ID,
		"product_id": plan.ProductID,
	}

	s, err := session.New(params)
	if err != nil {
		c.String(http.StatusInternalServerError, "checkout unavailable")
		return
	}

	c.Redirect(http.StatusTemporaryRedirect, s.URL)
}

func (h *StripeHandler) Webhook(c *gin.Context) {
	maxBytes := h.MaxWebhookBodyBytes
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	if c.Request.ContentLength > maxBytes {
		response.Err(c, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "Stripe webhook body exceeds the configured limit")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			response.Err(c, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "Stripe webhook body exceeds the configured limit")
			return
		}
		response.BadRequest(c, "read failed")
		return
	}

	secret := h.GetWebhookSecret()
	if secret == "" {
		slog.Error("stripe webhook received but no signing secret configured")
		response.BadRequest(c, "webhook not configured")
		return
	}
	event, err := webhook.ConstructEvent(body, c.GetHeader("Stripe-Signature"), secret)
	if err != nil {
		slog.Error("stripe webhook verification failed", "error", err.Error())
		response.BadRequest(c, "invalid signature")
		return
	}

	// Livemode gate: even with a valid signature, a test-mode event
	// must not be processed by a live server (or vice versa). Stripe
	// allows separate webhook endpoints per mode, so the secret alone
	// doesn't carry environment info — we check the event flag
	// against our configured mode. Without this, a leaked test secret
	// could replay arbitrary forged events at the production endpoint.
	if event.Livemode != h.Livemode {
		slog.Error("stripe webhook livemode mismatch",
			"event_id", event.ID, "event_livemode", event.Livemode,
			"server_livemode", h.Livemode)
		response.BadRequest(c, "livemode mismatch")
		return
	}

	// Idempotency: atomically check+record to prevent race conditions
	if !h.Store.TryRecordProcessedEvent(c, "stripe", event.ID) {
		c.JSON(http.StatusOK, gin.H{"received": true, "skipped": true})
		return
	}

	ctx := c.Request.Context()
	slog.Info("stripe webhook received", "type", event.Type, "id", event.ID)

	// handlerErr marks a failure that a redelivery could fix (Stripe API or
	// database unavailable). Such events are released and answered non-2xx
	// so Stripe retries them instead of the change being lost.
	var handlerErr error
	switch event.Type {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded":
		// A delayed payment method (ACH, SEPA debit...) completes the
		// session unpaid; the license waits for async_payment_succeeded.
		handlerErr = h.onCheckoutCompleted(ctx, event.Data.Raw)
	case "invoice.paid":
		handlerErr = h.onInvoicePaid(ctx, event.Data.Raw)
	case "customer.subscription.updated":
		h.onSubscriptionUpdated(ctx, event.Data.Raw)
	case "customer.subscription.deleted":
		handlerErr = h.onSubscriptionDeleted(ctx, event.Data.Raw)
	case "invoice.payment_failed":
		h.onPaymentFailed(ctx, event.Data.Raw)
	case "charge.refunded":
		handlerErr = h.onChargeRefunded(ctx, event.Data.Raw)
	case "charge.dispute.created":
		h.onDisputeCreated(ctx, event.Data.Raw)
	case "charge.dispute.closed":
		h.onDisputeClosed(ctx, event.Data.Raw)
	case "invoice.payment_action_required":
		h.onPaymentActionRequired(ctx, event.Data.Raw)
	case "customer.subscription.paused":
		h.onSubscriptionPaused(ctx, event.Data.Raw)
	case "customer.subscription.resumed":
		h.onSubscriptionResumed(ctx, event.Data.Raw)
	case "customer.subscription.trial_will_end":
		h.onTrialWillEnd(ctx, event.Data.Raw)
	case "invoice.upcoming":
		h.onInvoiceUpcoming(ctx, event.Data.Raw)
	case "customer.updated":
		h.onCustomerUpdated(ctx, event.Data.Raw)
	default:
		slog.Warn("stripe webhook: unhandled event type", "type", event.Type)
	}

	if handlerErr != nil {
		slog.Error("stripe webhook: handler failed, releasing for retry",
			"type", event.Type, "id", event.ID, "error", handlerErr)
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		h.Store.ForgetProcessedEvent(releaseCtx, "stripe", event.ID)
		response.Internal(c)
		return
	}

	c.JSON(http.StatusOK, gin.H{"received": true})
}

func (h *StripeHandler) onCheckoutCompleted(ctx context.Context, raw json.RawMessage) error {
	var data struct {
		ID              string `json:"id"`
		CustomerEmail   string `json:"customer_email"`
		CustomerDetails *struct {
			Email string `json:"email"`
		} `json:"customer_details"`
		Customer      string            `json:"customer"`
		Subscription  string            `json:"subscription"`
		PaymentIntent string            `json:"payment_intent"`
		Mode          string            `json:"mode"`
		PaymentStatus string            `json:"payment_status"`
		Metadata      map[string]string `json:"metadata"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}
	if !checkoutSettled(data.PaymentStatus) {
		slog.Info("stripe checkout: payment not settled yet, waiting for async_payment_succeeded",
			"session_id", data.ID, "payment_status", data.PaymentStatus)
		return nil
	}
	if data.Metadata == nil {
		data.Metadata = map[string]string{}
	}
	data.Metadata["session_id"] = data.ID
	email := data.CustomerEmail
	if email == "" && data.CustomerDetails != nil {
		email = data.CustomerDetails.Email
	}
	return h.fulfillCheckout(ctx, email, data.Customer, data.Subscription, data.PaymentIntent, data.Metadata, "webhook")
}

// checkoutSettled reports whether a checkout session's payment status
// allows fulfilling it: paid, or nothing to pay (a 100% discount or a
// free trial). "unpaid" means a delayed payment method is still pending.
func checkoutSettled(paymentStatus string) bool {
	return paymentStatus == "paid" || paymentStatus == "no_payment_required"
}

// checkoutSessionEmail returns the address the buyer paid with. Sessions
// Keygate creates may carry customer_email; Payment Links and other
// sessions created in Stripe only have it in customer_details.
func checkoutSessionEmail(sess *stripe.CheckoutSession) string {
	if sess.CustomerEmail != "" {
		return sess.CustomerEmail
	}
	if sess.CustomerDetails != nil {
		return sess.CustomerDetails.Email
	}
	return ""
}

// planForSessionPrice finds the plan whose Stripe price the session sold.
// Sessions Keygate did not create (Payment Links, sessions made in the
// Stripe Dashboard) carry no plan_id, and one-time purchases have no
// subscription to read the price from. Returns nil, nil when no line item
// matches a plan.
func (h *StripeHandler) planForSessionPrice(ctx context.Context, sessionID string) (*model.Plan, error) {
	params := &stripe.CheckoutSessionListLineItemsParams{Session: stripe.String(sessionID)}
	params.Context = ctx
	iter := session.ListLineItems(params)
	for iter.Next() {
		item := iter.LineItem()
		if item.Price == nil || item.Price.ID == "" {
			continue
		}
		plan, err := h.Store.FindPlanByStripePrice(ctx, item.Price.ID)
		if err == nil {
			return plan, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return nil, iter.Err()
}

// fulfillCheckout creates a license for a completed checkout session.
// Called by webhook, success page verification, and periodic sync.
//
// Every paid checkout session yields its own license, so one buyer can
// purchase several licenses for the same product (e.g. one per employee).
// Idempotency is keyed on the session ID, which all callers set: the claim
// is recorded before any work so concurrent callers can't both fulfill, and
// released on any failure before the license exists so a later caller can
// retry instead of the purchase being silently dropped.
//
// The returned error marks a failure a retry could fix (Stripe or the
// database unavailable); the webhook answers it non-2xx so Stripe
// redelivers the event.
func (h *StripeHandler) fulfillCheckout(ctx context.Context, email, customerID, subscriptionID, paymentIntentID string, metadata map[string]string, source string) error {
	sessionID := metadata["session_id"]
	if sessionID == "" {
		slog.Error("stripe checkout: missing session id, skipping", "subscription_id", subscriptionID, "source", source)
		return nil
	}
	if !h.Store.TryRecordProcessedEvent(ctx, "stripe_fulfill", sessionID) {
		return nil
	}
	keepClaim := false
	defer func() {
		if !keepClaim {
			// Detached from ctx: a canceled request is a common reason for
			// the failure, and a claim left behind blocks every retry.
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			h.Store.ForgetProcessedEvent(releaseCtx, "stripe_fulfill", sessionID)
		}
	}()

	// A subscription or one-time payment backs exactly one license. This
	// also covers sessions fulfilled before the session-ID claim existed.
	if subscriptionID != "" {
		if existing, err := h.Store.FindLicenseByStripeSubscription(ctx, subscriptionID); err == nil {
			slog.Info("stripe checkout: subscription already has a license",
				"subscription_id", subscriptionID, "existing_license", existing.ID, "source", source)
			keepClaim = true // nothing left to do
			return nil
		}
	} else if paymentIntentID != "" {
		if existing, err := h.Store.FindLicenseByStripePaymentIntent(ctx, paymentIntentID); err == nil {
			slog.Info("stripe checkout: payment already has a license",
				"payment_intent", paymentIntentID, "existing_license", existing.ID, "source", source)
			keepClaim = true // nothing left to do
			return nil
		}
	}

	var plan *model.Plan

	if subscriptionID != "" {
		plan = h.resolvePlan(ctx, subscriptionID)
	}
	if plan == nil && metadata["plan_id"] != "" {
		if p, err := h.Store.FindPlanByID(ctx, metadata["plan_id"]); err == nil {
			plan = p
		}
	}
	if plan == nil {
		p, err := h.planForSessionPrice(ctx, sessionID)
		if err != nil {
			slog.Error("stripe checkout: could not read session line items",
				"session_id", sessionID, "error", err, "source", source)
			return fmt.Errorf("read line items of %s: %w", sessionID, err)
		}
		plan = p
	}
	if plan == nil {
		// A paid purchase with no license: make it loud. The usual cause is
		// a Payment Link whose price no plan carries as its Stripe price.
		slog.Error("stripe checkout: paid session matches no plan, no license issued",
			"session_id", sessionID, "subscription_id", subscriptionID, "metadata", metadata, "source", source)
		return nil
	}

	// Resolve email from Stripe Customer (authoritative source)
	if customerID != "" {
		if cust, err := stripecustomer.Get(customerID, nil); err == nil && cust.Email != "" {
			email = cust.Email
		}
	}

	// Sign-in and portal lookups use the trimmed, lower-cased address; a
	// license stored any other way would never show up for its owner.
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		slog.Error("stripe checkout: paid session has no customer email, no license issued",
			"session_id", sessionID, "customer_id", customerID, "source", source)
		return nil
	}

	status := model.StatusActive
	if plan.LicenseType == "trial" {
		status = model.StatusTrialing
	}

	lic := &model.License{
		ProductID:        plan.ProductID,
		PlanID:           plan.ID,
		Email:            email,
		LicenseKey:       license.GenerateKey(""),
		PaymentProvider:  "stripe",
		StripeCustomerID: customerID,
		Status:           status,
	}

	if plan.LicenseType == "trial" && plan.TrialDays > 0 {
		until := time.Now().Add(time.Duration(plan.TrialDays) * 24 * time.Hour)
		lic.ValidUntil = &until
	}

	if subscriptionID != "" {
		lic.StripeSubscriptionID = subscriptionID
	} else {
		lic.StripePaymentIntentID = paymentIntentID
	}

	// Ensure a user record exists so the buyer appears in Customers.
	if u, err := h.Store.EnsureUser(ctx, email); err == nil {
		lic.UserID = u.ID
	} else {
		slog.Warn("stripe checkout: could not record customer", "email", email, "error", err)
	}

	if err := h.Store.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		slog.Error("stripe checkout: failed to create license", "email", email, "error", err)
		return fmt.Errorf("create license for %s: %w", sessionID, err)
	}
	keepClaim = true

	productName := h.productName(ctx, plan.ProductID)
	if email != "" {
		// Use DecryptLicenseKey for forward compatibility — Phase C will
		// drop the plaintext column and direct .LicenseKey reads will be empty.
		displayKey := h.Store.DecryptLicenseKey(lic)
		body := fmt.Sprintf(`<!DOCTYPE html>
<html><body style="font-family: -apple-system, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
<h2 style="color: #111;">Your %s License</h2>
<p>Your <strong>%s</strong> license is ready.</p>
<div style="background: #f4f4f5; border-radius: 8px; padding: 16px; margin: 16px 0; font-family: monospace; font-size: 18px; text-align: center; letter-spacing: 2px;">%s</div>
<p style="color: #666; font-size: 14px;">Keep this key safe. You'll need it to activate your software.</p>
</body></html>`, productName, plan.Name, displayKey)
		_ = h.Store.EnqueueEmail(ctx, email, "Your license for "+productName, body)
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "created",
		ActorType: source,
		Changes:   map[string]any{"provider": "stripe", "email": email, "plan": plan.Name},
	})

	if h.WebhookSvc != nil {
		h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.created", map[string]any{
			"license_id": lic.ID, "email": lic.Email, "plan_id": lic.PlanID,
		})
	}

	slog.Info("license created", "email", email, "plan", plan.Name, "source", source)
	return nil
}

// checkoutPaymentIntentID returns the session's payment intent ID, set for
// payment-mode (one-time) checkouts.
func checkoutPaymentIntentID(sess *stripe.CheckoutSession) string {
	if sess.PaymentIntent == nil {
		return ""
	}
	return sess.PaymentIntent.ID
}

// VerifyCheckoutSession handles GET /api/v1/checkout/verify?session_id=xxx
// Called by the success page to verify payment and create license (webhook fallback).
func (h *StripeHandler) VerifyCheckoutSession(c *gin.Context) {
	sessionID := c.Query("session_id")
	if sessionID == "" {
		response.BadRequest(c, "session_id is required")
		return
	}

	sess, err := session.Get(sessionID, &stripe.CheckoutSessionParams{})
	if err != nil {
		response.BadRequest(c, "invalid session")
		return
	}

	if !checkoutSettled(string(sess.PaymentStatus)) {
		response.OK(c, gin.H{"status": "pending"})
		return
	}

	custID := ""
	if sess.Customer != nil {
		custID = sess.Customer.ID
	}
	subID := ""
	if sess.Subscription != nil {
		subID = sess.Subscription.ID
	}

	meta := sess.Metadata
	if meta == nil {
		meta = map[string]string{}
	}
	meta["session_id"] = sess.ID

	// A retryable failure is left to the webhook and the periodic sync;
	// the success page has no retry of its own.
	email := checkoutSessionEmail(sess)
	_ = h.fulfillCheckout(
		c.Request.Context(),
		email,
		custID,
		subID,
		checkoutPaymentIntentID(sess),
		meta,
		"verify",
	)

	response.OK(c, gin.H{"status": "ok", "email": email})
}

// SyncRecentCheckouts scans Stripe for completed checkout sessions in the last
// interval and creates licenses for any that were missed by webhooks.
func (h *StripeHandler) SyncRecentCheckouts(ctx context.Context) {
	// List checkout sessions completed in the last 10 minutes
	cutoff := time.Now().Add(-10 * time.Minute).Unix()
	params := &stripe.CheckoutSessionListParams{
		Status: stripe.String("complete"),
	}
	params.Filters.AddFilter("created", "gte", fmt.Sprintf("%d", cutoff))
	params.Filters.AddFilter("limit", "", "50")

	iter := session.List(params)
	for iter.Next() {
		sess := iter.CheckoutSession()
		if !checkoutSettled(string(sess.PaymentStatus)) {
			continue
		}

		subID := ""
		if sess.Subscription != nil {
			subID = sess.Subscription.ID
		}
		custID := ""
		if sess.Customer != nil {
			custID = sess.Customer.ID
		}

		meta := sess.Metadata
		if meta == nil {
			meta = map[string]string{}
		}
		meta["session_id"] = sess.ID
		_ = h.fulfillCheckout(ctx, checkoutSessionEmail(sess), custID, subID, checkoutPaymentIntentID(sess), meta, "sync")
	}
	if err := iter.Err(); err != nil {
		slog.Error("stripe sync: failed to list sessions", "error", err)
	}
}

// webhookInvoice is the subset of a basil-era (2025-03-31+) Invoice
// object the webhook handlers read. The top-level `subscription` field
// was removed in 2025-03-31.basil; the subscription that generated an
// invoice now lives at parent.subscription_details.subscription.
// Parent is null for one-off (non-subscription) invoices.
type webhookInvoice struct {
	Parent *struct {
		SubscriptionDetails *struct {
			Subscription string `json:"subscription"`
		} `json:"subscription_details"`
	} `json:"parent"`
	HostedInvoiceURL string `json:"hosted_invoice_url"`
	AmountDue        int64  `json:"amount_due"`
	Currency         string `json:"currency"`
}

// subscriptionID returns the ID of the subscription that generated the
// invoice, or "" when the invoice has no subscription parent.
func (inv *webhookInvoice) subscriptionID() string {
	if inv.Parent == nil || inv.Parent.SubscriptionDetails == nil {
		return ""
	}
	return inv.Parent.SubscriptionDetails.Subscription
}

// subscriptionPeriodEnd returns the latest current_period_end across all
// of a subscription's items, fetched from Stripe. Items can bill on
// different cycles; access lasts until the last one lapses.
//
// invoice.paid uses this instead of anything on the invoice itself:
//   - the invoice's top-level period_end is the window in which pending
//     items were collected, which for a renewal is the *start* of the
//     new cycle;
//   - line periods include credit prorations for unused time (e.g. the
//     rest of an annual term after switching to monthly), which must
//     not grant access;
//   - the embedded lines list is only the first page, and prorations
//     sort before the subscription line, so the renewal line may not
//     be in the payload at all.
//
// The subscription's item periods have already advanced by the time
// the cycle's invoice is paid, so they are the paid-through horizon.
func (h *StripeHandler) subscriptionPeriodEnd(subID string) (int64, error) {
	var end int64
	iter := subscriptionitem.List(&stripe.SubscriptionItemListParams{Subscription: stripe.String(subID)})
	for iter.Next() {
		if pe := iter.SubscriptionItem().CurrentPeriodEnd; pe > end {
			end = pe
		}
	}
	return end, iter.Err()
}

func (h *StripeHandler) onInvoicePaid(ctx context.Context, raw json.RawMessage) error {
	var data webhookInvoice
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}
	subID := data.subscriptionID()
	if subID == "" {
		return nil
	}

	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, subID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err // database unavailable: let Stripe retry
	}
	reviveCanceled := false
	if lic.Status == model.StatusCanceled {
		live, err := subscriptionLiveNow(subID)
		if err != nil {
			return err // Stripe unavailable: let Stripe retry the payment event
		}
		reviveCanceled = live
	}
	wasPastDue := lic.Status == model.StatusPastDue
	// Capture the episode anchor BEFORE the write clears it.
	// Without this, notifyPaymentRecovered would always see a nil
	// PastDueAt and fall back to a license-wide tag — meaning the
	// second past_due → recovery cycle ever silently drops the email.
	var episode int64
	if lic.PastDueAt != nil {
		episode = lic.PastDueAt.Unix()
	}
	cols := []string{"status", "past_due_at"}
	// Never write valid_until from a missing period: a zero end would
	// expire the license at the Unix epoch. customer.subscription.updated
	// carries the same period, so a failed lookup here is recoverable.
	if periodEnd, err := h.subscriptionPeriodEnd(subID); err == nil && periodEnd > 0 {
		until := time.Unix(periodEnd, 0)
		lic.ValidUntil = &until
		cols = append(cols, "valid_until")
	} else {
		slog.Warn("stripe invoice.paid: subscription period unavailable, valid_until unchanged",
			"subscription_id", subID, "license_id", lic.ID, "error", err)
	}
	lic.Status = model.StatusActive
	lic.PastDueAt = nil
	// Paid: retried on a failed write, which is safe (it sets the same
	// state again) and keeps a paying customer from staying past due.
	landed, err := h.webhookWrite(ctx, lic, "invoice.paid", reviveCanceled, cols...)
	if err != nil || !landed {
		return err
	}

	// Recovery notification — shares the dedup path with
	// onSubscriptionUpdated. Some flows emit invoice.paid without a
	// matching subscription.updated, others emit both; both call
	// this helper which fires at most once per cycle (per episode).
	if wasPastDue {
		h.notifyPaymentRecovered(ctx, lic, episode)
	}
	return nil
}

// webhookSubscription is the subset of a basil-era Subscription object
// the webhook handlers read. Since 2025-03-31.basil the billing period
// is per item (items.data[].current_period_end); the top-level
// current_period_end no longer exists.
type webhookSubscription struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Items  struct {
		Data []struct {
			CurrentPeriodEnd int64 `json:"current_period_end"`
		} `json:"data"`
		HasMore bool `json:"has_more"`
	} `json:"items"`
}

// currentPeriodEnd returns the latest current_period_end across the
// embedded items (items can bill on different cycles; access lasts
// until the last one lapses), or 0 when there are no items. The result
// is incomplete when Items.HasMore is set.
func (sub *webhookSubscription) currentPeriodEnd() int64 {
	var end int64
	for _, item := range sub.Items.Data {
		if item.CurrentPeriodEnd > end {
			end = item.CurrentPeriodEnd
		}
	}
	return end
}

// applySubscriptionStatus maps a Stripe subscription status onto the
// license's lifecycle columns and returns the columns to write. Shared by
// the subscription webhook and by the refund reconciliation so the two
// never drift into disagreeing about what a Stripe status means.
// webhookWrite applies a license write driven by a Stripe event through
// the guarded store write. It reports whether the write landed; a write
// refused because the licence is revoked, suspended by an operator or
// ended is logged and reported as not landed with a nil error, and the
// caller skips its side effects. Any other error is returned.
func (h *StripeHandler) webhookWrite(ctx context.Context, lic *model.License, event string, reviveCanceled bool, cols ...string) (bool, error) {
	err := h.Store.UpdateLicenseFromWebhook(ctx, lic, reviveCanceled, cols...)
	if errors.Is(err, store.ErrLicenseRestricted) {
		slog.Info("stripe webhook: license is revoked, suspended by an operator, ended or unlinked; event not applied",
			"event", event, "license_id", lic.ID, "subscription_id", lic.StripeSubscriptionID)
		return false, nil
	}
	if err != nil {
		slog.Error("stripe webhook: license write failed", "event", event, "license_id", lic.ID, "error", err)
		return false, err
	}
	return true, nil
}

// subscriptionLiveNow reads the subscription from Stripe and reports
// whether it is live (active, trialing or past due). Used before a
// payment event may revive a canceled licence.
//
// A failed read is returned as an error, not as "not live": a payment
// event that cannot tell must be retried, or a paying customer whose
// "unpaid" subscription recovered stays canceled.
func subscriptionLiveNow(subID string) (bool, error) {
	sub, err := subscription.Get(subID, nil)
	if err != nil {
		return false, fmt.Errorf("read subscription %s: %w", subID, err)
	}
	if sub == nil {
		return false, nil
	}
	switch sub.Status {
	case stripe.SubscriptionStatusActive, stripe.SubscriptionStatusTrialing, stripe.SubscriptionStatusPastDue:
		return true, nil
	}
	return false, nil
}

func applySubscriptionStatus(lic *model.License, status string) []string {
	switch status {
	case "active":
		lic.Status = model.StatusActive
		// Recovery: customer fixed the card. Clear the dunning
		// anchor so a fresh past_due episode in the future starts
		// the ladder from day 0, not from the original failure.
		lic.PastDueAt = nil
		// The subscription is live again, so a cancellation stamp
		// left over from an earlier episode is now a lie — and
		// canceled_at is always written, so leaving it would rewrite
		// the stale value instead of clearing it.
		lic.CanceledAt = nil
	case "past_due":
		// Idempotent entry: only stamp past_due_at on first entry
		// (or when re-entering after a recovery). Without this a
		// burst of repeated payment_failed webhooks would reset the
		// clock each time and the day-7 / day-14 reminders would
		// keep getting pushed out.
		lic.Status = model.StatusPastDue
		if lic.PastDueAt == nil {
			now := time.Now()
			lic.PastDueAt = &now
		}
	case "trialing":
		lic.Status = model.StatusTrialing
		lic.CanceledAt = nil
	case "canceled", "unpaid":
		lic.Status = model.StatusCanceled
		if lic.CanceledAt == nil {
			now := time.Now()
			lic.CanceledAt = &now
		}
		lic.PastDueAt = nil
	}
	return []string{"status", "canceled_at", "past_due_at"}
}

func (h *StripeHandler) onSubscriptionUpdated(ctx context.Context, raw json.RawMessage) {
	var data webhookSubscription
	if json.Unmarshal(raw, &data) != nil {
		return
	}

	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.ID)
	if err != nil {
		return
	}

	// Capture the prior state BEFORE mutating — recovery side-effects
	// (clearing past_due_at, firing the recovered email) only run when
	// the transition is actually past_due → active.
	wasPastDue := lic.Status == model.StatusPastDue
	wasCanceled := lic.Status == model.StatusCanceled
	// Anchor for the episode-scoped recovered notification tag.
	// Captured here because the write below nulls past_due_at.
	var episode int64
	if lic.PastDueAt != nil {
		episode = lic.PastDueAt.Unix()
	}
	cols := applySubscriptionStatus(lic, data.Status)

	periodEnd := data.currentPeriodEnd()
	if data.Items.HasMore {
		// The embedded items list is truncated; the latest period may be
		// on a later page.
		var err error
		if periodEnd, err = h.subscriptionPeriodEnd(data.ID); err != nil {
			periodEnd = 0
		}
	}
	if periodEnd > 0 {
		until := time.Unix(periodEnd, 0)
		lic.ValidUntil = &until
		cols = append(cols, "valid_until")
	} else {
		slog.Warn("stripe customer.subscription.updated: no item period, valid_until unchanged",
			"subscription_id", data.ID, "license_id", lic.ID)
	}
	// A payload saying "live" may predate the end; only a fresh read
	// may bring a canceled licence back.
	reviveCanceled := false
	if wasCanceled && lic.Status != model.StatusCanceled {
		live, err := subscriptionLiveNow(data.ID)
		if err != nil {
			// Not retried (order-sensitive); invoice.paid, which is
			// retried, revives it if the subscription is live.
			slog.Warn("stripe customer.subscription.updated: subscription read failed, canceled licence not revived",
				"subscription_id", data.ID, "license_id", lic.ID, "error", err)
		}
		reviveCanceled = live
	}
	// Not retried: Stripe retries out of order, and an older state
	// applied late would undo a newer one.
	if landed, _ := h.webhookWrite(ctx, lic, "customer.subscription.updated", reviveCanceled, cols...); !landed {
		return
	}

	// Recovery notification fires only on past_due → active. Routed
	// through notifyPaymentRecovered so concurrent webhooks (Stripe
	// sometimes sends invoice.paid + customer.subscription.updated
	// in parallel) collapse into one email + one webhook dispatch.
	if wasPastDue && lic.Status == model.StatusActive {
		h.notifyPaymentRecovered(ctx, lic, episode)
	}
}

// notifyPaymentRecovered fires the recovery email + webhook exactly
// once per past_due episode.
//
// `episode` is the past_due_at Unix epoch captured BEFORE the
// recovery write clears the column. It enters the notification tag
// so a license that lapses → recovers → lapses → recovers in the
// same year gets the email twice (once per episode), instead of
// being permanently silenced after the first recovery by the
// notifications (license_id, tag) UNIQUE constraint.
//
// episode == 0 is a defensive fallback for legacy rows that
// somehow lack past_due_at; we still dedupe on the bare tag in
// that case to avoid a double-send within the single missing
// episode.
func (h *StripeHandler) notifyPaymentRecovered(ctx context.Context, lic *model.License, episode int64) {
	tag := "payment_recovered"
	if episode > 0 {
		tag = fmt.Sprintf("payment_recovered:%d", episode)
	}
	productName := ""
	if p, err := h.Store.FindProductByID(ctx, lic.ProductID); err == nil {
		productName = p.Name
	}
	// Claimed before anything is sent: invoice.paid and
	// subscription.updated often arrive together, and a check-then-record
	// let both send the email and dispatch the webhook.
	if claimed, err := h.Store.ClaimNotification(ctx, lic.ID, tag); err != nil || !claimed {
		return
	}
	if h.Email != nil {
		h.Email.SendPaymentRecovered(lic.Email, productName)
	}
	if h.WebhookSvc != nil {
		h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.payment_recovered", map[string]any{
			"license_id": lic.ID, "email": lic.Email,
		})
	}
}

func (h *StripeHandler) onSubscriptionDeleted(ctx context.Context, raw json.RawMessage) error {
	var data struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}

	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	lic.Status = model.StatusCanceled
	now := time.Now()
	lic.CanceledAt = &now
	lic.PastDueAt = nil
	// Retried on a failed write: Stripe never revives a deleted
	// subscription, so a late retry has no newer state to undo.
	landed, err := h.webhookWrite(ctx, lic, "customer.subscription.deleted", false, "status", "canceled_at", "past_due_at")
	if err != nil || !landed {
		return err
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "canceled",
		ActorType: "webhook", Changes: map[string]any{"provider": "stripe"},
	})

	if h.WebhookSvc != nil {
		h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.canceled", map[string]any{
			"license_id": lic.ID, "email": lic.Email, "reason": "subscription_deleted",
		})
	}
	return nil
}

func (h *StripeHandler) onPaymentFailed(ctx context.Context, raw json.RawMessage) {
	var data webhookInvoice
	if json.Unmarshal(raw, &data) != nil || data.subscriptionID() == "" {
		return
	}

	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.subscriptionID())
	if err != nil {
		return
	}

	if lic.Status == model.StatusActive {
		now := time.Now()
		lic.Status = model.StatusPastDue
		lic.PastDueAt = &now
		if landed, _ := h.webhookWrite(ctx, lic, "invoice.payment_failed", false, "status", "past_due_at"); !landed {
			return
		}

		h.Store.Audit(ctx, &model.AuditLog{
			Entity: "license", EntityID: lic.ID, Action: "payment_failed",
			ActorType: "webhook", Changes: map[string]any{"provider": "stripe"},
		})

		if h.WebhookSvc != nil {
			h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.payment_failed", map[string]any{
				"license_id": lic.ID, "email": lic.Email,
			})
		}
	}
}

func (h *StripeHandler) onChargeRefunded(ctx context.Context, raw json.RawMessage) error {
	var data struct {
		ID             string `json:"id"`
		Customer       string `json:"customer"`
		Amount         int64  `json:"amount"`
		AmountRefunded int64  `json:"amount_refunded"`
		Refunded       bool   `json:"refunded"`
		PaymentIntent  string `json:"payment_intent"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}

	lic, err := h.licenseForCharge(ctx, data.ID, data.Customer, data.PaymentIntent)
	if err != nil {
		return fmt.Errorf("resolve license for charge %s: %w", data.ID, err)
	}
	if lic == nil {
		return nil
	}

	if data.Refunded {
		// A refund is not a cancellation. Stripe keeps a subscription
		// running when one of its charges is refunded, and a merchant
		// refunding a single month out of goodwill does not mean the
		// customer should lose access. So don't infer the license's fate
		// from the refund: ask Stripe what the subscription actually is
		// now and mirror that.
		if lic.StripeSubscriptionID != "" {
			status, err := h.reconcileSubscription(ctx, lic)
			if err != nil {
				return fmt.Errorf("reconcile subscription %s after refund: %w", lic.StripeSubscriptionID, err)
			}
			h.Store.Audit(ctx, &model.AuditLog{
				Entity: "license", EntityID: lic.ID, Action: "refunded",
				ActorType: "webhook",
				Changes: map[string]any{
					"reason": "full_refund", "provider": "stripe", "charge_id": data.ID,
					"amount_refunded": data.AmountRefunded,
					// What Stripe says about the subscription itself, so
					// the trail shows whether billing actually stopped.
					"subscription_id": lic.StripeSubscriptionID, "subscription_status": status,
					"license_status": lic.Status,
				},
			})
			return nil
		}

		// No subscription behind the purchase (one-time / lifetime):
		// refunding it undoes the sale outright, and there is no provider
		// state left that would ever say so.
		lic.Status = model.StatusRevoked
		if lic.CanceledAt == nil {
			now := time.Now()
			lic.CanceledAt = &now
		}
		if err := h.Store.UpdateLicenseAndSubscription(ctx, lic, "status", "canceled_at"); err != nil {
			return fmt.Errorf("revoke license %s: %w", lic.ID, err)
		}

		h.Store.Audit(ctx, &model.AuditLog{
			Entity: "license", EntityID: lic.ID, Action: "revoked",
			ActorType: "webhook",
			Changes:   map[string]any{"reason": "full_refund", "provider": "stripe", "charge_id": data.ID},
		})
	} else if data.AmountRefunded > 0 {
		h.Store.Audit(ctx, &model.AuditLog{
			Entity: "license", EntityID: lic.ID, Action: "partial_refund",
			ActorType: "webhook",
			Changes:   map[string]any{"amount_refunded": data.AmountRefunded, "provider": "stripe"},
		})
	}
	return nil
}

// reconcileSubscription re-reads the subscription from Stripe and writes
// the license to match it, returning the Stripe status it found.
//
// Used where a webhook tells us money moved but not what became of the
// subscription. Guessing there is how a license ends up marked canceled
// while Stripe keeps billing the card — or revoked while the customer is
// still paying. An error means the read or the write failed and the event
// must be redelivered, never that the subscription is gone.
func (h *StripeHandler) reconcileSubscription(ctx context.Context, lic *model.License) (string, error) {
	sub, err := subscription.Get(lic.StripeSubscriptionID, nil)
	if err != nil {
		return "", err
	}

	cols := applySubscriptionStatus(lic, string(sub.Status))

	periodEnd := int64(0)
	if sub.Items != nil {
		for _, item := range sub.Items.Data {
			if item.CurrentPeriodEnd > periodEnd {
				periodEnd = item.CurrentPeriodEnd
			}
		}
		// The embedded page is truncated; a later item may carry the
		// latest period.
		if sub.Items.HasMore {
			if end, listErr := h.subscriptionPeriodEnd(sub.ID); listErr == nil && end > periodEnd {
				periodEnd = end
			}
		}
	}
	if periodEnd > 0 {
		until := time.Unix(periodEnd, 0)
		lic.ValidUntil = &until
		cols = append(cols, "valid_until")
	}

	// Guarded like any Stripe-driven write; this one comes from a fresh
	// read, so it may revive a canceled licence whose subscription is live.
	if _, err := h.webhookWrite(ctx, lic, "reconcile", true, cols...); err != nil {
		return "", err
	}
	return string(sub.Status), nil
}

// licenseForCharge resolves the license a charge paid for, or nil when no
// license can be attributed to it with certainty. A customer can hold
// several licenses (one per purchase), so the customer alone doesn't
// identify it: one-time purchases store their payment intent, and
// subscription charges are traced through their invoice to the
// subscription, which backs exactly one license. Only licenses with
// neither mapping (bought before payment intents were stored) fall back to
// the customer, and only when exactly one such license exists.
//
// An error means the lookup itself failed and may succeed on retry; it is
// never collapsed into "no license", which would acknowledge the refund.
func (h *StripeHandler) licenseForCharge(ctx context.Context, chargeID, customerID, paymentIntentID string) (*model.License, error) {
	if paymentIntentID != "" {
		lic, err := h.Store.FindLicenseByStripePaymentIntent(ctx, paymentIntentID)
		if err == nil {
			return lic, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}

		subID, err := h.subscriptionForPaymentIntent(paymentIntentID)
		if err != nil {
			return nil, err
		}
		if subID != "" {
			lic, err := h.Store.FindLicenseByStripeSubscription(ctx, subID)
			if errors.Is(err, sql.ErrNoRows) {
				slog.Warn("stripe charge: no license for subscription", "charge_id", chargeID, "subscription_id", subID)
				return nil, nil
			}
			return lic, err
		}
	}

	if customerID == "" {
		return nil, nil
	}
	lics, err := h.Store.ListLicensesByStripeCustomer(ctx, customerID)
	if err != nil {
		return nil, err
	}
	var unmapped []*model.License
	for _, l := range lics {
		if l.StripePaymentIntentID == "" && l.StripeSubscriptionID == "" {
			unmapped = append(unmapped, l)
		}
	}
	if len(unmapped) != 1 {
		if len(lics) > 0 {
			slog.Error("stripe charge: cannot attribute charge to a license; not revoking",
				"charge_id", chargeID, "customer_id", customerID, "payment_intent", paymentIntentID,
				"licenses", len(lics), "unmapped_licenses", len(unmapped))
		}
		return nil, nil
	}
	return unmapped[0], nil
}

// subscriptionForPaymentIntent returns the subscription whose invoice was
// paid by the payment intent, or "" if it wasn't an invoice payment.
func (h *StripeHandler) subscriptionForPaymentIntent(paymentIntentID string) (string, error) {
	params := &stripe.InvoicePaymentListParams{
		Payment: &stripe.InvoicePaymentListPaymentParams{
			Type:          stripe.String("payment_intent"),
			PaymentIntent: stripe.String(paymentIntentID),
		},
	}
	params.AddExpand("data.invoice")
	iter := invoicepayment.List(params)
	for iter.Next() {
		inv := iter.InvoicePayment().Invoice
		if inv != nil && inv.Parent != nil && inv.Parent.SubscriptionDetails != nil &&
			inv.Parent.SubscriptionDetails.Subscription != nil {
			return inv.Parent.SubscriptionDetails.Subscription.ID, nil
		}
	}
	if err := iter.Err(); err != nil {
		return "", fmt.Errorf("list invoice payments for %s: %w", paymentIntentID, err)
	}
	return "", nil
}

func (h *StripeHandler) CancelSubscription(c *gin.Context) {
	var req struct {
		LicenseID string `json:"license_id" binding:"required"`
		Immediate bool   `json:"immediate"` // false = cancel at period end (default)
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_id is required")
		return
	}

	lic, err := h.Store.FindLicenseByID(c, req.LicenseID)
	if err != nil {
		response.NotFound(c, "license not found")
		return
	}

	emailVal, _ := c.Get("email")
	if e, ok := emailVal.(string); !ok || lic.Email != e {
		response.Forbidden(c, "not your license")
		return
	}

	if lic.StripeSubscriptionID == "" {
		response.BadRequest(c, "no active subscription")
		return
	}

	if req.Immediate {
		_, err = subscription.Cancel(lic.StripeSubscriptionID, nil)
		if err != nil {
			response.Internal(c)
			return
		}
		now := time.Now()
		lic.Status = model.StatusCanceled
		lic.CanceledAt = &now
		lic.ValidUntil = &now
		// With the subscription row, as every other status write: the
		// customer.subscription.deleted webhook that follows repeats it
		// if this one fails, so a failure is logged, not answered.
		if err := h.Store.UpdateLicenseAndSubscription(c, lic, "status", "canceled_at", "valid_until"); err != nil {
			slog.Error("stripe: immediate cancel not recorded locally", "license_id", lic.ID, "error", err)
		}
	} else {
		sub, updateErr := subscription.Update(lic.StripeSubscriptionID, &stripe.SubscriptionParams{
			CancelAtPeriodEnd: stripe.Bool(true),
		})
		if updateErr != nil {
			response.Internal(c)
			return
		}
		// Set ValidUntil to when Stripe will cancel the subscription.
		// Without that date in the answer (cancel_at 0) the
		// subscription.updated webhook sets it: time.Unix(0) would end
		// the licence at once, on 1970-01-01. The write is guarded so it
		// cannot push the date back out on a licence that has already
		// ended (an immediate cancel or revoke racing this one).
		if sub.CancelAt > 0 {
			periodEnd := time.Unix(sub.CancelAt, 0)
			if err := h.Store.SetLiveLicenseValidUntil(c, lic.ID, periodEnd); err != nil {
				slog.Warn("stripe: cancel-at-period-end valid_until not written", "license_id", lic.ID, "error", err)
			}
		}
	}

	h.Store.Audit(c, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "cancel_requested",
		ActorType: "user",
		Changes:   map[string]any{"immediate": req.Immediate},
	})

	productName := ""
	if lic.Product != nil {
		productName = lic.Product.Name
	} else if p, err := h.Store.FindProductByID(c, lic.ProductID); err == nil {
		productName = p.Name
	}
	if h.Email != nil {
		h.Email.SendSubscriptionCanceled(lic.Email, productName, req.Immediate)
	}

	response.OK(c, gin.H{
		"status":    "canceled",
		"immediate": req.Immediate,
	})
}

func (h *StripeHandler) ChangePlan(c *gin.Context) {
	// There is no proration switch. It was the customer's to set, and
	// "none" let one move to a dearer plan for the rest of a period
	// without paying the difference, then move back before renewal.
	var req struct {
		LicenseID  string `json:"license_id" binding:"required"`
		NewPriceID string `json:"new_price_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_id and new_price_id are required")
		return
	}

	// Order matters: license + ownership check FIRST so an attacker
	// probing Bob's session against Alice's license_id can't
	// distinguish "wrong owner" from "bad price" via response codes.
	// Without this, a 400 on an unknown price_id leaks the existence
	// of Alice's license.
	lic, err := h.Store.FindLicenseByID(c, req.LicenseID)
	if err != nil {
		response.NotFound(c, "license not found")
		return
	}

	emailVal, _ := c.Get("email")
	if e, ok := emailVal.(string); !ok || lic.Email != e {
		response.Forbidden(c, "not your license")
		return
	}

	newPlan, err := h.Store.FindPlanByStripePrice(c, req.NewPriceID)
	if err != nil || newPlan == nil {
		response.BadRequest(c, "invalid new_price_id")
		return
	}

	if lic.StripeSubscriptionID == "" {
		response.BadRequest(c, "license has no Stripe subscription")
		return
	}

	if newPlan.ProductID != lic.ProductID {
		response.BadRequest(c, "new plan must belong to the same product")
		return
	}

	// Plan availability gates. Without these a leaked price_id for a
	// deprecated / non-subscription plan could be used to side-step
	// the merchant's pricing strategy:
	//   - inactive plans were taken off the public catalogue; honoring
	//     them on change-plan reopens a discontinued tier.
	//   - perpetual / trial plans aren't subscription-billable; Stripe
	//     would happily swap the subscription item but the resulting
	//     license_type wouldn't match the column semantics anywhere
	//     downstream (renewal email, dunning, expiry).
	if !newPlan.Active {
		response.Err(c, http.StatusBadRequest, "PLAN_INACTIVE",
			"target plan is no longer available")
		return
	}
	if newPlan.LicenseType != "subscription" {
		response.Err(c, http.StatusBadRequest, "NOT_SUBSCRIPTION_PLAN",
			"change-plan only accepts subscription plans")
		return
	}

	sub, err := subscription.Get(lic.StripeSubscriptionID, nil)
	if err != nil || len(sub.Items.Data) == 0 {
		response.Internal(c)
		return
	}

	// Always prorated: the customer pays for the time spent on each plan.
	prorationBehavior := "create_prorations"

	params := &stripe.SubscriptionParams{
		ProrationBehavior: stripe.String(prorationBehavior),
		Items: []*stripe.SubscriptionItemsParams{
			{
				ID:    stripe.String(sub.Items.Data[0].ID),
				Price: stripe.String(req.NewPriceID),
			},
		},
	}

	updatedSub, err := subscription.Update(lic.StripeSubscriptionID, params)
	if err != nil {
		response.Internal(c)
		return
	}

	oldPlanID := lic.PlanID
	lic.PlanID = newPlan.ID
	_ = h.Store.UpdateLicense(c, lic, "plan_id")

	if subRecord, err := h.Store.FindSubscriptionByLicense(c, lic.ID); err == nil {
		subRecord.PlanID = newPlan.ID
		_ = h.Store.UpdateSubscription(c, subRecord, "plan_id")
	}
	_ = updatedSub // used for audit context

	h.Store.Audit(c, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "plan_changed",
		ActorType: "user",
		Changes: map[string]any{
			"old_plan_id": oldPlanID, "new_plan_id": newPlan.ID,
			"proration": prorationBehavior,
		},
	})

	response.OK(c, gin.H{
		"status":        "plan_changed",
		"new_plan_id":   newPlan.ID,
		"new_plan_name": newPlan.Name,
		"proration":     prorationBehavior,
	})
}

func (h *StripeHandler) onDisputeCreated(ctx context.Context, raw json.RawMessage) {
	var dispute struct {
		ID       string `json:"id"`
		Charge   string `json:"charge"`
		Reason   string `json:"reason"`
		Status   string `json:"status"`
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	}
	if json.Unmarshal(raw, &dispute) != nil {
		return
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "dispute", EntityID: dispute.ID, Action: "created",
		ActorType: "webhook",
		Changes: map[string]any{
			"charge_id": dispute.Charge,
			"reason":    dispute.Reason,
			"amount":    dispute.Amount,
			"status":    dispute.Status,
		},
	})
}

func (h *StripeHandler) onDisputeClosed(ctx context.Context, raw json.RawMessage) {
	var dispute struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(raw, &dispute) != nil {
		return
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "dispute", EntityID: dispute.ID, Action: "closed",
		ActorType: "webhook",
		Changes:   map[string]any{"status": dispute.Status, "reason": dispute.Reason},
	})
}

// CreatePortalSession creates a Stripe billing portal session for the user to manage payment methods.
func (h *StripeHandler) CreatePortalSession(c *gin.Context) {
	var req struct {
		LicenseID string `json:"license_id" binding:"required"`
		ReturnURL string `json:"return_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_id is required")
		return
	}

	lic, err := h.Store.FindLicenseByID(c, req.LicenseID)
	if err != nil {
		response.NotFound(c, "license not found")
		return
	}

	// Verify ownership
	emailVal, _ := c.Get("email")
	if e, ok := emailVal.(string); !ok || lic.Email != e {
		response.Forbidden(c, "not your license")
		return
	}

	if lic.StripeCustomerID == "" {
		response.BadRequest(c, "no Stripe customer associated")
		return
	}

	returnURL := req.ReturnURL
	if returnURL == "" {
		returnURL = h.BaseURL + "/portal"
	}

	params := &stripe.BillingPortalSessionParams{
		Customer:  stripe.String(lic.StripeCustomerID),
		ReturnURL: stripe.String(returnURL),
	}
	s, err := portalsession.New(params)
	if err != nil {
		response.Internal(c)
		return
	}

	response.OK(c, gin.H{"url": s.URL})
}

// ListInvoices returns invoice history for a license's Stripe customer.
func (h *StripeHandler) ListInvoices(c *gin.Context) {
	licenseID := c.Query("license_id")
	if licenseID == "" {
		response.BadRequest(c, "license_id is required")
		return
	}

	lic, err := h.Store.FindLicenseByID(c, licenseID)
	if err != nil {
		response.NotFound(c, "license not found")
		return
	}

	// Verify ownership
	emailVal, _ := c.Get("email")
	if e, ok := emailVal.(string); !ok || lic.Email != e {
		response.Forbidden(c, "not your license")
		return
	}

	if lic.StripeCustomerID == "" {
		response.OK(c, gin.H{"invoices": []any{}})
		return
	}

	params := &stripe.InvoiceListParams{
		Customer: stripe.String(lic.StripeCustomerID),
	}
	params.Filters.AddFilter("limit", "", "20")

	type invoiceItem struct {
		ID          string `json:"id"`
		Number      string `json:"number"`
		Status      string `json:"status"`
		AmountDue   int64  `json:"amount_due"`
		AmountPaid  int64  `json:"amount_paid"`
		Currency    string `json:"currency"`
		Created     int64  `json:"created"`
		PeriodStart int64  `json:"period_start"`
		PeriodEnd   int64  `json:"period_end"`
		InvoicePDF  string `json:"invoice_pdf"`
		HostedURL   string `json:"hosted_url"`
	}

	var invoices []invoiceItem
	iter := stripeinvoice.List(params)
	for iter.Next() {
		inv := iter.Invoice()
		invoices = append(invoices, invoiceItem{
			ID:          inv.ID,
			Number:      inv.Number,
			Status:      string(inv.Status),
			AmountDue:   inv.AmountDue,
			AmountPaid:  inv.AmountPaid,
			Currency:    string(inv.Currency),
			Created:     inv.Created,
			PeriodStart: inv.PeriodStart,
			PeriodEnd:   inv.PeriodEnd,
			InvoicePDF:  inv.InvoicePDF,
			HostedURL:   inv.HostedInvoiceURL,
		})
	}
	if err := iter.Err(); err != nil {
		response.Internal(c)
		return
	}

	response.OK(c, gin.H{"invoices": invoices})
}

func (h *StripeHandler) onPaymentActionRequired(ctx context.Context, raw json.RawMessage) {
	var data webhookInvoice
	if json.Unmarshal(raw, &data) != nil || data.subscriptionID() == "" {
		return
	}
	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.subscriptionID())
	if err != nil {
		return
	}
	// Notify user to complete 3DS/SCA authentication
	productName := h.productName(ctx, lic.ProductID)
	if h.Email != nil {
		h.Email.SendPaymentActionRequired(lic.Email, productName, data.HostedInvoiceURL)
	}
	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "payment_action_required",
		ActorType: "webhook", Changes: map[string]any{"provider": "stripe"},
	})
}

func (h *StripeHandler) onSubscriptionPaused(ctx context.Context, raw json.RawMessage) {
	var data struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return
	}
	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.ID)
	if err != nil {
		return
	}
	lic.Status = model.StatusSuspended
	now := time.Now()
	lic.SuspendedAt = &now
	// Recorded as Stripe's suspension (suspended_by), which a resume
	// lifts; it does not replace an operator's.
	if landed, _ := h.webhookWrite(ctx, lic, "customer.subscription.paused", false, "status", "suspended_at"); !landed {
		return
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "suspended",
		ActorType: "webhook", Changes: map[string]any{"reason": "subscription_paused", "provider": "stripe"},
	})
	if h.WebhookSvc != nil {
		h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.suspended", map[string]any{
			"license_id": lic.ID, "email": lic.Email, "reason": "subscription_paused",
		})
	}
}

func (h *StripeHandler) onSubscriptionResumed(ctx context.Context, raw json.RawMessage) {
	var data struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return
	}
	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.ID)
	if err != nil {
		return
	}
	lic.Status = model.StatusActive
	lic.SuspendedAt = nil
	// Lifts a Stripe pause only: an operator's suspension stays.
	if landed, _ := h.webhookWrite(ctx, lic, "customer.subscription.resumed", false, "status", "suspended_at"); !landed {
		return
	}

	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "reinstated",
		ActorType: "webhook", Changes: map[string]any{"reason": "subscription_resumed", "provider": "stripe"},
	})
	if h.WebhookSvc != nil {
		h.WebhookSvc.Dispatch(ctx, lic.ProductID, "license.reinstated", map[string]any{
			"license_id": lic.ID, "email": lic.Email,
		})
	}
}

func (h *StripeHandler) onTrialWillEnd(ctx context.Context, raw json.RawMessage) {
	var data struct {
		ID       string `json:"id"`
		TrialEnd int64  `json:"trial_end"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return
	}
	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.ID)
	if err != nil {
		return
	}
	productName := h.productName(ctx, lic.ProductID)
	trialEnd := time.Unix(data.TrialEnd, 0).UTC().Format("2006-01-02")
	if h.Email != nil {
		h.Email.SendTrialEnding(lic.Email, productName, trialEnd)
	}
}

func (h *StripeHandler) onInvoiceUpcoming(ctx context.Context, raw json.RawMessage) {
	var data webhookInvoice
	if json.Unmarshal(raw, &data) != nil || data.subscriptionID() == "" {
		return
	}
	lic, err := h.Store.FindLicenseByStripeSubscription(ctx, data.subscriptionID())
	if err != nil {
		return
	}
	// Renewal reminder is handled by expiry checker, but this is a backup from Stripe
	// Just audit it
	h.Store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "invoice_upcoming",
		ActorType: "webhook", Changes: map[string]any{"amount_due": data.AmountDue, "currency": data.Currency},
	})
}

func (h *StripeHandler) onCustomerUpdated(ctx context.Context, raw json.RawMessage) {
	var data struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if json.Unmarshal(raw, &data) != nil || data.ID == "" {
		return
	}
	// Update email on all licenses for this customer
	if data.Email != "" {
		h.Store.UpdateLicenseEmailByStripeCustomer(ctx, data.ID, data.Email)
	}
}

func (h *StripeHandler) productName(ctx context.Context, productID string) string {
	if p, err := h.Store.FindProductByID(ctx, productID); err == nil && p.Name != "" {
		return p.Name
	}
	slog.Warn("product name not found, using fallback", "product_id", productID)
	return "Your Software"
}

func (h *StripeHandler) resolvePlan(ctx context.Context, subID string) *model.Plan {
	sub, err := subscription.Get(subID, nil)
	if err != nil || len(sub.Items.Data) == 0 {
		return nil
	}
	plan, err := h.Store.FindPlanByStripePrice(ctx, sub.Items.Data[0].Price.ID)
	if err != nil {
		return nil
	}
	return plan
}
