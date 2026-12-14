package reconcile_test

import (
	"slices"
	"testing"

	"dn42-autopeer/internal/control/reconcile"
)

func TestDecide(t *testing.T) {
	cases := []struct {
		name     string
		desired  reconcile.Desired
		observed reconcile.Observed
		apply    bool
		recover  bool
	}{
		{
			name:     "in sync",
			desired:  reconcile.Desired{Revision: 4},
			observed: reconcile.Observed{Revision: 4},
			apply:    false,
		},
		{
			name:     "revision moved",
			desired:  reconcile.Desired{Revision: 5},
			observed: reconcile.Observed{Revision: 4},
			apply:    true,
		},
		{
			name:     "drift without revision change",
			desired:  reconcile.Desired{Revision: 4},
			observed: reconcile.Observed{Revision: 4, Dirty: true, Mismatched: []string{"/etc/bird/dn42/peers/x.conf"}},
			apply:    true,
		},
		{
			name:     "missing file",
			desired:  reconcile.Desired{Revision: 4},
			observed: reconcile.Observed{Revision: 4, Dirty: true, Missing: []string{"/etc/wireguard/x.conf"}},
			apply:    true,
		},
		{
			name:     "pending journal forces recovery",
			desired:  reconcile.Desired{Revision: 4},
			observed: reconcile.Observed{Revision: 3, Pending: true},
			apply:    true,
			recover:  true,
		},
		{
			name:     "no desired state yet",
			desired:  reconcile.Desired{},
			observed: reconcile.Observed{Revision: 0},
			apply:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := reconcile.Decide(tc.desired, tc.observed)
			if decision.Apply != tc.apply || decision.RecoverFirst != tc.recover {
				t.Fatalf("decision = %+v, want apply=%v recover=%v", decision, tc.apply, tc.recover)
			}
			if !tc.apply && len(decision.Reasons) == 0 {
				t.Fatal("expected an explanation even when no apply is needed")
			}
			if !slices.IsSorted(decision.Reasons) {
				t.Fatalf("reasons are not sorted: %v", decision.Reasons)
			}
		})
	}
}

func TestDecideReportsBothCauses(t *testing.T) {
	decision := reconcile.Decide(
		reconcile.Desired{Revision: 9},
		reconcile.Observed{
			Revision:   8,
			Dirty:      true,
			Missing:    []string{"/b"},
			Mismatched: []string{"/a"},
		},
	)
	want := []string{"agent reports drift", "missing /b", "modified /a", "revision 8 -> 9"}
	slices.Sort(want)
	if !slices.Equal(decision.Reasons, want) {
		t.Fatalf("reasons = %v, want %v", decision.Reasons, want)
	}
}
