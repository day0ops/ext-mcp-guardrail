package toolpolicy

import "testing"

func TestEvaluate(t *testing.T) {
	p := New("get_stock_history, delete_account")

	tool, denied := p.Evaluate([]byte(`{"name":"get_stock_history","arguments":{"symbol":"AAPL"}}`))
	if !denied || tool != "get_stock_history" {
		t.Fatalf("expected denied get_stock_history, got tool=%q denied=%v", tool, denied)
	}

	// Case-insensitive match.
	_, denied = p.Evaluate([]byte(`{"name":"DELETE_ACCOUNT"}`))
	if !denied {
		t.Fatal("expected case-insensitive match to deny DELETE_ACCOUNT")
	}

	_, denied = p.Evaluate([]byte(`{"name":"get_stock_price","arguments":{"symbol":"AAPL"}}`))
	if denied {
		t.Fatal("expected get_stock_price to pass")
	}

	_, denied = p.Evaluate([]byte(`not json`))
	if denied {
		t.Fatal("expected malformed JSON to pass through, not deny")
	}

	_, denied = p.Evaluate(nil)
	if denied {
		t.Fatal("expected empty params to pass through")
	}
}

func TestNewEmptyDenyList(t *testing.T) {
	p := New("")
	_, denied := p.Evaluate([]byte(`{"name":"anything"}`))
	if denied {
		t.Fatal("expected empty deny list to never deny")
	}
}
