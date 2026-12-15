package main

import "testing"

func TestEndpointsPlanCoversRegisteredAgents(t *testing.T) {
	for _, n := range []string{"agent-a", "agent-b", "agent-c", "agent-d", "agent-e"} {
		if len(endpointsOf[n]) == 0 {
			t.Errorf("%s has no endpoints", n)
		}
	}
}
