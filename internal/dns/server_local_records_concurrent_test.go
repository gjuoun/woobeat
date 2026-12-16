package dns

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestServerUpdateLocalRecordsConcurrent(t *testing.T) {
	cfg, eng := testEngine(t, "127.0.0.1:1", "127.0.0.1:1")
	addrA := netip.MustParseAddr("10.191.0.5")
	addrB := netip.MustParseAddr("10.191.0.6")

	srv, err := NewServer(Options{
		Config:       cfg.DNS,
		Engine:       eng,
		LocalSuffix:  "Woobeat",
		LocalRecords: map[string]netip.Addr{"Alice": addrA},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	query := buildTestQuery(t, 0x2222, "alice.woobeat.", dnsmessage.TypeA)
	suffixes := []string{"Woobeat", " woobeat. "}

	const (
		writers    = 4
		readers    = 8
		iterations = 100
	)
	failCh := make(chan string, 16)
	report := func(msg string) {
		select {
		case failCh <- msg:
		default:
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				addr := addrA
				if (i+id)%2 == 1 {
					addr = addrB
				}
				records := map[string]netip.Addr{"Alice": addr}
				if err := srv.UpdateLocalRecords(records, suffixes[i%len(suffixes)]); err != nil {
					report(fmt.Sprintf("UpdateLocalRecords: %v", err))
					return
				}
			}
		}(w)
	}
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				reply := srv.handleQuery(query, "udp")
				ips, _, err := ExtractAnswerIPs(reply)
				if err != nil {
					report(fmt.Sprintf("ExtractAnswerIPs: %v", err))
					return
				}
				if len(ips) != 1 || (ips[0] != addrA && ips[0] != addrB) {
					report(fmt.Sprintf("local query answer = %v, want %v or %v", ips, addrA, addrB))
					return
				}
			}
		}()
	}
	wg.Wait()
	close(failCh)
	for msg := range failCh {
		t.Error(msg)
	}

	if err := srv.UpdateLocalRecords(map[string]netip.Addr{"Bob": addrB}, "Corp"); err != nil {
		t.Fatalf("UpdateLocalRecords suffix switch: %v", err)
	}
	corpQuery := buildTestQuery(t, 0x3333, "bob.corp.", dnsmessage.TypeA)
	reply := srv.handleQuery(corpQuery, "udp")
	ips, _, err := ExtractAnswerIPs(reply)
	if err != nil {
		t.Fatalf("ExtractAnswerIPs after suffix switch: %v", err)
	}
	if len(ips) != 1 || ips[0] != addrB {
		t.Errorf("bob.corp = %v, want %v", ips, addrB)
	}
}
