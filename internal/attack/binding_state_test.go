package attack

import "testing"

func TestBindingStatePreservesAdvertisedInterfaces(t *testing.T) {
	state := &BindingState{}
	for i := 1; i <= 2; i++ {
		state.Record(BindingOutcome{
			Binding: "JSONRPC", Endpoint: "https://agent.example/rpc", Interface: i,
			Status: BindingNotAttempted,
		})
	}
	state.Record(BindingOutcome{
		Binding: "JSONRPC", Endpoint: "https://agent.example/rpc", Status: BindingTested,
	})
	outcomes := state.Snapshot()
	if len(outcomes) != 3 || outcomes[0].Interface != 1 || outcomes[0].Status != BindingNotAttempted ||
		outcomes[1].Interface != 2 || outcomes[1].Status != BindingNotAttempted ||
		outcomes[2].Interface != 0 || outcomes[2].Status != BindingTested {
		t.Fatalf("binding outcomes=%+v", outcomes)
	}
}

func TestBindingStateMatchesOneAdvertisedInterface(t *testing.T) {
	state := &BindingState{}
	state.Record(BindingOutcome{Binding: "JSONRPC", Endpoint: "https://agent.example/rpc",
		Interface: 1, Status: BindingNotAttempted})
	state.Record(BindingOutcome{Binding: "JSONRPC", Endpoint: "https://agent.example/rpc",
		Status: BindingTested})
	outcomes := state.Snapshot()
	if len(outcomes) != 1 || outcomes[0].Interface != 1 || outcomes[0].Status != BindingTested {
		t.Fatalf("binding outcomes=%+v", outcomes)
	}
}
