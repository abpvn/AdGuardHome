package home

import (
	"testing"
	"uuid"

	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
)

// TestForkClientCustomFieldsRoundTrip guards fork-specific client fields from
// being dropped during upstream refactors/merges.
func TestForkClientCustomFieldsRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	conf := &configmgr.Client{
		Name: "cli1",
		IDs:  []string{"1.2.3.4"},
		UID:  uuid.MustParse("01020304-0506-0708-090a-0b0c0d0e0f10"),
		Filters: []configmgr.ClientFilter{{
			Enabled: true,
			URL:     "https://example.test/block.txt",
			Name:    "Block",
			ID:      7,
		}},
		WhitelistFilters: []configmgr.ClientFilter{{
			Enabled: true,
			URL:     "https://example.test/allow.txt",
			Name:    "Allow",
			ID:      8,
		}},
		UserRules:         []string{"||example.org^"},
		ECHDisabled:       true,
		UseGlobalFilters:  false,
		UseGlobalSettings: true,
	}

	cli, err := newPersistentClient(ctx, conf, testLogger, 0, 0)
	require.NoError(t, err)

	assert.Equal(t, conf.UserRules, cli.UserRules)
	assert.True(t, cli.ECHDisabled)
	assert.False(t, cli.UseGlobalFilters)
	require.Len(t, cli.Filters, 1)
	require.Len(t, cli.WhitelistFilters, 1)
	assert.Equal(t, "https://example.test/block.txt", cli.Filters[0].URL)
	assert.Equal(t, rules.ListID(7), cli.Filters[0].ID)
	assert.Equal(t, "https://example.test/allow.txt", cli.WhitelistFilters[0].URL)
	assert.Equal(t, rules.ListID(8), cli.WhitelistFilters[0].ID)

	c := newClientsContainer(t)
	err = c.storage.Add(ctx, cli)
	require.NoError(t, err)

	out := &configmgr.ClientsConfig{Sources: &configmgr.ClientSourcesConfig{}}
	c.WriteDiskConfig(out)

	require.Len(t, out.Persistent, 1)
	got := out.Persistent[0]
	assert.Equal(t, []string{"||example.org^"}, got.UserRules)
	assert.True(t, got.ECHDisabled)
	assert.False(t, got.UseGlobalFilters)
	require.Len(t, got.Filters, 1)
	require.Len(t, got.WhitelistFilters, 1)
	assert.Equal(t, "https://example.test/block.txt", got.Filters[0].URL)
	assert.Equal(t, 7, got.Filters[0].ID)
	assert.Equal(t, "https://example.test/allow.txt", got.WhitelistFilters[0].URL)
	assert.Equal(t, 8, got.WhitelistFilters[0].ID)
}

func TestForkClientCustomConfigSchema(t *testing.T) {
	t.Parallel()

	const clientYAML = `
name: cli1
ids:
  - 1.2.3.4
filters:
  - enabled: true
    url: https://example.test/block.txt
    name: Block
    id: 7
whitelist_filters:
  - enabled: true
    url: https://example.test/allow.txt
    name: Allow
    id: 8
user_rules:
  - '||example.org^'
ech_disabled: true
use_global_filters: false
`

	var c configmgr.Client
	err := yaml.Unmarshal([]byte(clientYAML), &c)
	require.NoError(t, err)

	assert.Equal(t, []string{"||example.org^"}, c.UserRules)
	assert.True(t, c.ECHDisabled)
	assert.False(t, c.UseGlobalFilters)
	require.Len(t, c.Filters, 1)
	assert.Equal(t, "https://example.test/block.txt", c.Filters[0].URL)
	require.Len(t, c.WhitelistFilters, 1)
	assert.Equal(t, "https://example.test/allow.txt", c.WhitelistFilters[0].URL)

	b, err := yaml.Marshal(&c)
	require.NoError(t, err)
	s := string(b)
	for _, want := range []string{"user_rules:", "filters:", "whitelist_filters:", "ech_disabled:", "use_global_filters:"} {
		assert.Contains(t, s, want)
	}

	const sourcesYAML = `
arp: true
dhcp: true
hosts: true
rdns: true
whois: true
cache_size: 5000
`
	var src configmgr.ClientSourcesConfig
	err = yaml.Unmarshal([]byte(sourcesYAML), &src)
	require.NoError(t, err)
	assert.Equal(t, 5000, src.CacheSize)

	sb, err := yaml.Marshal(&src)
	require.NoError(t, err)
	assert.Contains(t, string(sb), "cache_size:")
}
