package store

import (
	"context"

	"github.com/tabloy/keygate/internal/model"
)

// FindAnonymousTrialPlan returns the plan a product hands out as its
// anonymous trial, or sql.ErrNoRows when it offers none.
func (s *Store) FindAnonymousTrialPlan(ctx context.Context, productID string) (*model.Plan, error) {
	p := new(model.Plan)
	return p, s.DB.NewSelect().Model(p).
		Relation("Entitlements").Relation("Product").
		Where("plan.product_id = ?", productID).
		Where("plan.anonymous_trial AND plan.active").
		Where("plan.license_type = 'trial' AND plan.trial_days > 0").
		Scan(ctx)
}

// StartDeviceTrial records t unless the device already had a trial of the
// product, and returns the row that stands: t itself, or the original one
// with its original dates. The unique key decides, so concurrent first
// launches agree on a single trial.
func (s *Store) StartDeviceTrial(ctx context.Context, t *model.DeviceTrial) (trial *model.DeviceTrial, created bool, err error) {
	if t.ID == "" {
		t.ID = newID()
	}
	res, err := s.DB.NewInsert().Model(t).
		On("CONFLICT (product_id, device_hash) DO NOTHING").Exec(ctx)
	if err != nil {
		return nil, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	trial = new(model.DeviceTrial)
	err = s.DB.NewSelect().Model(trial).
		Where("product_id = ? AND device_hash = ?", t.ProductID, t.DeviceHash).Scan(ctx)
	return trial, n == 1, err
}
