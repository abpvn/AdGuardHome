package filtering

import (
	"os"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitForClient_Rebuild(t *testing.T) {
	d := newDNSFilter(t)

	clientName := "test-client"
	rules1 := []string{"||example.com^"}
	rules2 := []string{"||example.net^"}

	// First initialization
	d.InitForClient(clientName, nil, nil, rules1)

	setts := &Settings{
		ClientName:             clientName,
		FilteringEnabled:       true,
		ProtectionEnabled:      true,
		UseGlobalFilters:       false,
		ClientFilters:          []FilterYAML{},
		ClientWhiteListFilters: []FilterYAML{},
	}

	// Check if example.com is blocked
	res1, err := d.CheckHostRules("example.com", 1, setts)
	require.NoError(t, err)
	assert.True(t, res1.Reason.Matched(), "example.com should be blocked by rules1")

	// Second initialization with different rules
	d.DeleteClientFtlEngine(clientName)
	d.InitForClient(clientName, nil, nil, rules2)

	// Check if example.net is blocked
	res2, err := d.CheckHostRules("example.net", 1, setts)
	require.NoError(t, err)
	assert.True(t, res2.Reason.Matched(), "example.net should be blocked after re-init")

	// Check if example.com is NO LONGER blocked
	res3, err := d.CheckHostRules("example.com", 1, setts)
	require.NoError(t, err)
	assert.False(t, res3.Reason.Matched(), "example.com should NOT be blocked after re-init")
}

// TestInitForClient_NoMetadataParse checks that building a client filtering
// engine reads a filter file only once, for the rule storage.  The metadata of
// the filter must not be loaded by [DNSFilter.InitForClient].
func TestInitForClient_NoMetadataParse(t *testing.T) {
	d := newDNSFilter(t)

	const (
		clientName = "test-client"
		filterHost = "metadata.example"
	)

	filters := []FilterYAML{{
		Enabled: true,
		Filter:  Filter{ID: 2},
	}}

	err := os.WriteFile(
		filters[0].Path(d.conf.DataDir),
		[]byte("! title: client list\n||"+filterHost+"^\n"),
		aghos.DefaultPermFile,
	)
	require.NoError(t, err)

	d.InitForClient(clientName, nil, filters, nil)

	res, err := d.CheckHostRules(filterHost, dns.TypeA, regressionClientSettings(clientName, false))
	require.NoError(t, err)
	assert.Equal(t, FilteredBlockList, res.Reason)

	assert.Zero(t, filters[0].RulesCount, "metadata must be loaded lazily")
	assert.True(t, filters[0].LastUpdated.IsZero(), "metadata must be loaded lazily")
	assert.Empty(t, filters[0].Name, "metadata must be loaded lazily")
}
