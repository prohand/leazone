package app

import (
	"fmt"
	"testing"

	"github.com/prohand/leazone/internal/config"
)

func TestHostAddresses(t *testing.T) {
	cfg := &config.Config{
		VIP:         "192.168.1.10/24",
		ClusterAddr: "https://192.168.1.2:7443",
		Peers:       []string{"https://192.168.1.3:7443", "https://node3.lan:7443"},
	}
	got := fmt.Sprint(hostAddresses(cfg))
	if want := "[192.168.1.10 192.168.1.2 192.168.1.3]"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if got := hostAddresses(&config.Config{}); len(got) != 0 {
		t.Fatalf("single node: %v", got)
	}
}
