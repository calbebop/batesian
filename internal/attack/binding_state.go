package attack

import "sync"

type BindingStatus string

const (
	BindingTested        BindingStatus = "tested"
	BindingNotApplicable BindingStatus = "not_applicable"
	BindingInconclusive  BindingStatus = "inconclusive"
	BindingNotAttempted  BindingStatus = "not_attempted"
)

type BindingOutcome struct {
	Binding   string        `json:"binding"`
	Endpoint  string        `json:"endpoint"`
	Interface int           `json:"interface_index,omitempty"`
	Status    BindingStatus `json:"status"`
	Reason    string        `json:"reason,omitempty"`
}

type BindingState struct {
	mu       sync.Mutex
	outcomes []BindingOutcome
}

func (s *BindingState) Record(outcome BindingOutcome) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A shared URL can advertise multiple tenant routes; do not guess which ran.
	if outcome.Interface == 0 {
		pending := -1
		for i, existing := range s.outcomes {
			if existing.Binding == outcome.Binding && existing.Endpoint == outcome.Endpoint &&
				existing.Interface != 0 && existing.Status == BindingNotAttempted {
				if pending != -1 {
					pending = -2
					break
				}
				pending = i
			}
		}
		if pending >= 0 {
			outcome.Interface = s.outcomes[pending].Interface
			s.outcomes[pending] = outcome
			return
		}
	}
	for i, existing := range s.outcomes {
		if existing.Binding != outcome.Binding || existing.Endpoint != outcome.Endpoint {
			continue
		}
		if existing.Interface == outcome.Interface {
			s.outcomes[i] = outcome
			return
		}
	}
	s.outcomes = append(s.outcomes, outcome)
}

func (s *BindingState) Snapshot() []BindingOutcome {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]BindingOutcome(nil), s.outcomes...)
}
