package dnsforward

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/dnsproxy/proxy"
)

// BenchmarkProcessInitialSettings measures the per-request work of resolving a
// persistent client and building its filtering settings.  It is the benchmark
// used to compare the settings-allocation optimization.
func BenchmarkProcessInitialSettings(b *testing.B) {
	const cliID = "bench-client"

	baseCtx := context.Background()
	filtering.InitModule(baseCtx, testLogger)

	cli := &client.Persistent{
		Name:           "bench-client",
		ClientIDs:      []client.ClientID{cliID},
		UID:            client.NewUID(),
		Tags:           []string{"device_pc", "os_linux"},
		SafeSearchConf: &filtering.SafeSearchConfig{Enabled: true},
		BlockedServices: &filtering.BlockedServices{
			IDs:      []string{"facebook"},
			Schedule: schedule.EmptyWeekly(),
		},
		UseOwnSettings:        true,
		FilteringEnabled:      true,
		UseOwnBlockedServices: true,
	}

	storage, err := client.NewStorage(baseCtx, &client.StorageConfig{
		BaseLogger: testLogger,
		Logger:     testLogger,
	})
	if err != nil {
		b.Fatal(err)
	}
	if err = storage.Add(baseCtx, cli); err != nil {
		b.Fatal(err)
	}

	cc := &clientsContainer{
		OnGetClient: func(_ string, addr netip.Addr) (got *client.Persistent) {
			return storage.GetClient(cliID, addr)
		},
		OnClientCustomUpstreamConfig: func(*client.Persistent) (conf *proxy.CustomUpstreamConfig) {
			return nil
		},
		OnUpdateCommonUpstreamConfig: func(*client.CommonUpstreamConfig) {},
		OnClearUpstreamCache:         func() {},
		OnIsPersistentClient:         func(string, netip.Addr) (ok bool) { return true },
	}

	s := createTestServer(b, &filtering.Config{
		BlockingMode: filtering.BlockingModeDefault,
	}, ServerConfig{
		UDPListenAddrs:   []*net.UDPAddr{{}},
		TCPListenAddrs:   []*net.TCPAddr{{}},
		TLSConf:          &TLSConfig{},
		UpstreamMode:     proxy.UpstreamModeLoadBalance,
		EDNSClientSubnet: &EDNSClientSubnet{},
		ClientsContainer: cc,
		ServePlainDNS:    true,
	}, testTLSManager)
	s.dnsFilter.SetProtectionStatus(true, nil)

	ctx := contextWithClientID(baseCtx, cliID)
	dctx := &dnsContext{
		proxyCtx: &proxy.DNSContext{
			Req:  createTestMessage("host."),
			Addr: testClientAddrPort,
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if rc := s.processInitial(ctx, testLogger, dctx); rc != resultCodeSuccess {
			b.Fatalf("unexpected result code: %d", rc)
		}
	}
}
