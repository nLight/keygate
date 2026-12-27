package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/pkg/apperr"
)

type DeviceTrialInput struct {
	ProductID  string
	Identifier string
}

type DeviceTrialResult struct {
	Status     string    `json:"status"` // "trialing" | "expired"
	TrialID    string    `json:"trial_id"`
	PlanID     string    `json:"plan_id"`
	StartedAt  time.Time `json:"started_at"`
	ValidUntil time.Time `json:"valid_until"`
	// Token is absent once the trial is over.
	Token string         `json:"token,omitempty"`
	Meta  map[string]any `json:"meta"`
}

// StartDeviceTrial gives a device its one anonymous trial of a product.
// Asking again never extends it: the original dates come back, with a
// token while the trial runs and without one after it ended.
func (s *LicenseService) StartDeviceTrial(ctx context.Context, in DeviceTrialInput) (*DeviceTrialResult, error) {
	plan, err := s.store.FindAnonymousTrialPlan(ctx, in.ProductID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, apperr.Internal(err)
	}
	// One answer for an unknown product, one with no anonymous trial and
	// one whose type has no devices.
	if err != nil || plan.Product == nil || !model.ProductSupports(plan.Product.Type, model.CapActivations) {
		return nil, apperr.New(404, "TRIAL_NOT_AVAILABLE", "no trial is available for this product")
	}

	// Whole seconds, so the dates in the response equal the ones in the
	// token, which carries unix seconds.
	now := s.token.Now().UTC().Truncate(time.Second)
	trial, created, err := s.store.StartDeviceTrial(ctx, &model.DeviceTrial{
		ProductID:  plan.ProductID,
		DeviceHash: deviceTrialHash(plan.ProductID, in.Identifier),
		StartedAt:  now,
		EndsAt:     now.Add(time.Duration(plan.TrialDays) * 24 * time.Hour),
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if created {
		s.logger.Info("device trial started", "trial_id", trial.ID, "product_id", trial.ProductID)
	}

	res := &DeviceTrialResult{
		Status: model.StatusExpired, TrialID: trial.ID, PlanID: plan.ID,
		StartedAt: trial.StartedAt.UTC(), ValidUntil: trial.EndsAt.UTC(),
		Meta: responseMeta(),
	}
	if !trial.EndsAt.After(now) {
		return res, nil
	}
	res.Status = model.StatusTrialing
	// Signed to the end of the trial, not for OFFLINE_TOKEN_TTL: there is
	// no license behind it that could be revoked meanwhile, so a check-in
	// would only take the trial away from people who are offline.
	res.Token, err = s.signClaims(&model.License{
		ID: trial.ID, ProductID: trial.ProductID, PlanID: plan.ID, Plan: plan,
		Status: model.StatusTrialing, ValidUntil: &trial.EndsAt,
	}, in.Identifier, now, trial.EndsAt, 0)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return res, nil
}

// deviceTrialHash is what stands for a device in device_trials. Changing
// it gives every device a new trial.
func deviceTrialHash(productID, identifier string) string {
	h := sha256.Sum256([]byte(productID + ":" + identifier))
	return hex.EncodeToString(h[:])
}
