package filtering

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/AdGuardHome/internal/aghrenameio"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/ioutil"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil/urlutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
)

// filterDir is the subdirectory of a data directory to store downloaded
// filters.
const filterDir = "filters"

// AllClientName Pass this as client name if want to update all client filter
const AllClientName = "__ALL__"

// FilterYAML represents a filter list in the configuration file.
//
// TODO(e.burkov):  Investigate if the field ordering is important.
type FilterYAML struct {
	Enabled bool
	// TODO(m.kazantsev):  Refactor.
	URL         string    // URL or a file path
	Name        string    `yaml:"name"`
	RulesCount  int       `yaml:"-"`
	LastUpdated time.Time `yaml:"-"`
	checksum    uint32    // checksum of the file data
	white       bool

	// UID is the unique ID of the filter.
	UID rulelist.UID `yaml:"uid"`

	Filter `yaml:",inline"`
}
type ClientFilterYAML struct {
	Names       map[string]string `yaml:"names"`
	*FilterYAML `yaml:",inline"`
}

func ToFilterYAML(clientFilters []ClientFilterYAML, clientName string) []FilterYAML {
	filtersYAML := []FilterYAML{}
	for _, cf := range clientFilters {
		if clientName != AllClientName {
			if _, ok := cf.Names[clientName]; !ok {
				// Skip filter does not own by clientName when it present
				continue
			}
		}
		filtersYAML = append(filtersYAML, *cf.FilterYAML)
	}
	return filtersYAML
}

func FromFilterYAML(filtersYAML []FilterYAML) []ClientFilterYAML {
	clientFiltersYAML := []ClientFilterYAML{}
	for _, f := range filtersYAML {
		f := f
		cf := &ClientFilterYAML{
			FilterYAML: &f,
		}
		clientFiltersYAML = append(clientFiltersYAML, *cf)
	}
	return clientFiltersYAML
}

// Clear filter rules
func (filter *FilterYAML) unload() {
	filter.RulesCount = 0
	filter.checksum = 0
}

// Path to the filter contents
func (filter *FilterYAML) Path(dataDir string) string {
	return filepath.Join(
		dataDir,
		filterDir,
		strconv.FormatUint(uint64(filter.ID), 10)+".txt",
	)
}

// ensureName sets provided title or default name for the filter if it doesn't
// have name already.
func (filter *FilterYAML) ensureName(title string) {
	if filter.Name != "" {
		return
	}

	if title != "" {
		filter.Name = title

		return
	}

	filter.Name = fmt.Sprintf("List %d", filter.ID)
}

// toInternal converts the filter into a rule-list filter for the new rule-list
// storage.  Local file paths must match one of safeFSPatterns.
func (filter *FilterYAML) toInternal(safeFSPatterns []string) (flt *rulelist.Filter, err error) {
	u, err := parseFilterURL(filter.URL)
	if err != nil {
		return nil, fmt.Errorf("parsing url: %w", err)
	}

	if u.Scheme == urlutil.SchemeFile {
		p := filepath.Clean(u.Path)
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("path %q is not absolute", p)
		} else if !pathMatchesAny(safeFSPatterns, p) {
			return nil, fmt.Errorf("path %q does not match safe patterns", p)
		}
	}

	return rulelist.NewFilter(&rulelist.FilterConfig{
		URL:         u,
		Name:        filter.Name,
		UID:         filter.UID,
		URLFilterID: filter.ID,
		Enabled:     filter.Enabled,
	})
}

// parseFilterURL parses the given urlStr into an [url.URL].  Absolute file
// paths are converted into file URLs.
func parseFilterURL(urlStr string) (u *url.URL, err error) {
	if filepath.IsAbs(urlStr) {
		return &url.URL{
			Scheme: urlutil.SchemeFile,
			Path:   filepath.Clean(urlStr),
		}, nil
	}

	u, err = url.Parse(urlStr)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			// Return only the underlying error.
			return nil, urlErr.Err
		}

		return nil, err
	}

	return u, nil
}

// toRuleListFilters converts flts into rule-list filters.  Invalid filters are
// logged and skipped.
func (d *DNSFilter) toRuleListFilters(
	ctx context.Context,
	flts []FilterYAML,
) (res []*rulelist.Filter) {
	res = make([]*rulelist.Filter, 0, len(flts))
	for _, f := range flts {
		flt, err := f.toInternal(d.safeFSPatterns)
		if err != nil {
			d.logger.WarnContext(ctx, "filter to rule-list", "id", f.ID, slogutil.KeyError, err)

			continue
		}

		res = append(res, flt)
	}

	return res
}

const (
	// errFilterNotExist is returned from [filterSetProperties] when there are
	// no lists with the desired URL to update.
	//
	// TODO(e.burkov):  Use wherever the same error is needed.
	errFilterNotExist errors.Error = "url doesn't exist"

	// errFilterExists is returned from [filterSetProperties] when there is
	// another filter having the same URL as the one updated.
	//
	// TODO(e.burkov):  Use wherever the same error is needed.
	errFilterExists errors.Error = "url already exists"
)

// filterSetProperties searches for the particular filter list by url and sets
// the values of newList to it, updating afterwards if needed.  It returns true
// if the update was performed and the filtering engine restart is required.
func (d *DNSFilter) filterSetProperties(
	listURL string,
	newList FilterYAML,
	isAllowlist bool,
) (shouldRestart bool, err error) {
	d.conf.filtersMu.Lock()
	defer d.conf.filtersMu.Unlock()

	filters := d.conf.Filters
	if isAllowlist {
		filters = d.conf.WhitelistFilters
	}

	i := slices.IndexFunc(filters, func(flt FilterYAML) bool { return flt.URL == listURL })
	if i == -1 {
		return false, errFilterNotExist
	}

	flt := &filters[i]
	d.logger.DebugContext(context.TODO(), "updating filter", "name", newList.Name, "old_id", flt.ID)

	defer func(oldURL, oldName string, oldEnabled bool, oldUpdated time.Time, oldRulesCount int) {
		if err != nil {
			flt.URL = oldURL
			flt.Name = oldName
			flt.Enabled = oldEnabled
			flt.LastUpdated = oldUpdated
			flt.RulesCount = oldRulesCount
		}
	}(flt.URL, flt.Name, flt.Enabled, flt.LastUpdated, flt.RulesCount)

	flt.Name = newList.Name

	if flt.URL != newList.URL {
		if d.filterExistsLocked(newList.URL) {
			return false, errFilterExists
		}

		shouldRestart = true

		flt.URL = newList.URL
		flt.LastUpdated = time.Time{}
		flt.unload()
	}

	if flt.Enabled != newList.Enabled {
		flt.Enabled = newList.Enabled
		shouldRestart = true
	}

	if !flt.Enabled {
		// TODO(e.burkov):  The validation of the contents of the new URL is
		// currently skipped if the rule list is disabled.  This makes it
		// possible to set a bad rules source, but the validation should still
		// kick in when the filter is enabled.  Consider changing this behavior
		// to be stricter.
		flt.unload()

		return shouldRestart, err
	}

	if !shouldRestart {
		return false, nil
	}

	return d.Update(flt)
}

// filterExists returns true if a filter with the same url exists in d.  It's
// safe for concurrent use.
func (d *DNSFilter) filterExists(url string) (ok bool) {
	d.conf.filtersMu.RLock()
	defer d.conf.filtersMu.RUnlock()

	r := d.filterExistsLocked(url)

	return r
}

// filterExistsLocked returns true if d contains the filter with the same url.
// d.filtersMu is expected to be locked.
func (d *DNSFilter) filterExistsLocked(url string) (ok bool) {
	for _, f := range d.conf.Filters {
		if f.URL == url {
			return true
		}
	}

	for _, f := range d.conf.WhitelistFilters {
		if f.URL == url {
			return true
		}
	}

	return false
}

// AssignUniqueFilterID assigns a globally unique filter ID when flt.ID is zero
// or already used by another filter.
func (d *DNSFilter) AssignUniqueFilterID(flt *FilterYAML) {
	d.conf.filtersMu.Lock()
	defer d.conf.filtersMu.Unlock()

	for flt.ID == 0 || d.filterIDExistsLocked(flt.ID) {
		flt.ID = d.idGen.next()
	}
}

// filterIDExistsLocked reports whether id is used by any known filter.
// d.filtersMu is expected to be locked.
func (d *DNSFilter) filterIDExistsLocked(id rules.ListID) (ok bool) {
	for i := range d.conf.Filters {
		if d.conf.Filters[i].ID == id {
			return true
		}
	}

	for i := range d.conf.WhitelistFilters {
		if d.conf.WhitelistFilters[i].ID == id {
			return true
		}
	}

	for i := range d.conf.ClientsFilters {
		if d.conf.ClientsFilters[i].ID == id {
			return true
		}
	}

	return false
}

// filterAdd adds a new filter to d.  It returns an error if a filter with the
// same URL already exists.
func (d *DNSFilter) filterAdd(flt FilterYAML) (err error) {
	defer func() { err = errors.Annotate(err, "adding filter: %w") }()

	d.conf.filtersMu.Lock()
	defer d.conf.filtersMu.Unlock()

	// Check for duplicates.
	if d.filterExistsLocked(flt.URL) {
		return errFilterExists
	}

	if flt.UID == (rulelist.UID{}) {
		flt.UID = rulelist.NewUID()
	}

	if flt.white {
		d.conf.WhitelistFilters = append(d.conf.WhitelistFilters, flt)
	} else {
		d.conf.Filters = append(d.conf.Filters, flt)
	}

	return nil
}

// ensureFilterIDs assigns new IDs to filters that don't have one.
func (d *DNSFilter) ensureFilterIDs(ctx context.Context, flts []FilterYAML) {
	for i := range flts {
		flt := &flts[i]
		if flt.ID == 0 {
			newID := d.idGen.next()
			d.logger.WarnContext(ctx, "filter has no id", "idx", i, "new_id", newID)
			flt.ID = newID
		}
		if flt.UID == (rulelist.UID{}) {
			flt.UID = rulelist.NewUID()
		}
	}
}

// LoadFilters loads filters from the disk and assigns IDs/UIDs when missing.
func (d *DNSFilter) LoadFilters(ctx context.Context, flts []FilterYAML) {
	for i := range flts {
		flt := &flts[i]

		if flt.ID == 0 {
			newID := d.idGen.next()
			d.logger.WarnContext(ctx, "filter has no id", "idx", i, "new_id", newID)

			flt.ID = newID
		}

		if flt.UID == (rulelist.UID{}) {
			newUID := rulelist.NewUID()
			d.logger.WarnContext(ctx, "filter has no uid", "idx", i, "new_uid", newUID)

			flt.UID = newUID
		}

		if !flt.Enabled {
			// No need to load a filter that is not enabled.
			continue
		}

		err := d.load(ctx, flt)
		if err != nil {
			d.logger.ErrorContext(ctx, "loading filter", "id", flt.ID, slogutil.KeyError, err)
		}
	}
}

// LoadClientFilters Load client filters from the disk
// And if any filter has zero ID, assign a new one
func (d *DNSFilter) LoadClientFilters(array []ClientFilterYAML) {
	ctx := context.TODO()
	for i := range array {
		filter := &array[i] // otherwise we're operating on a copy
		if filter.ID == 0 {
			newID := d.idGen.next()
			d.logger.InfoContext(ctx, "filtering: warning: filter has no id", "index", i, "new_id", newID)

			filter.ID = newID
		}

		if !filter.Enabled {
			// No need to load a filter that is not enabled
			continue
		}

		err := d.loadClientFilter(filter)
		if err != nil {
			d.logger.ErrorContext(ctx, "filtering: loading filter", "id", filter.ID, slogutil.KeyError, err)
		}
	}
}

func (d *DNSFilter) loadRuleStorage(ctx context.Context, blockFilters, allowFilters []Filter) (
	rulesStorage, rulesStorageAllow *filterlist.RuleStorage, isError bool,
) {
	rulesStorage, errBlock := newRuleStorage(blockFilters)
	if errBlock != nil {
		d.logger.ErrorContext(ctx, "filtering: init filter for client error by rulesStorage", slogutil.KeyError, errBlock)
	}

	rulesStorageAllow, errAllow := newRuleStorage(allowFilters)
	if errAllow != nil {
		d.logger.ErrorContext(ctx, "filtering: init filter for client error by rulesStorageAllow", slogutil.KeyError, errAllow)
	}
	return rulesStorage, rulesStorageAllow, errBlock != nil || errAllow != nil
}

// clientFilteringEngineArtifacts contains the compiled filtering artifacts for a
// single client.  It is built without holding [DNSFilter.clientEngineLock] and
// then installed under that lock.
type clientFilteringEngineArtifacts struct {
	rulesStorage          *filterlist.RuleStorage
	filteringEngine       *urlfilter.DNSEngine
	rulesStorageAllow     *filterlist.RuleStorage
	filteringEngineAllow  *urlfilter.DNSEngine
	usesGlobalCustomRules bool
	key                   string
}

// close releases resources held by artifacts that were not installed.
func (a *clientFilteringEngineArtifacts) close(ctx context.Context, l *slog.Logger) {
	if a == nil {
		return
	}

	if a.rulesStorage != nil {
		if err := a.rulesStorage.Close(); err != nil {
			l.ErrorContext(ctx, "filtering: closing client rules storage", slogutil.KeyError, err)
		}
	}

	if a.rulesStorageAllow != nil {
		if err := a.rulesStorageAllow.Close(); err != nil {
			l.ErrorContext(ctx, "filtering: closing client allow rules storage", slogutil.KeyError, err)
		}
	}
}

// sharedClientEngine contains compiled filtering artifacts shared by clients
// with identical effective filter configuration.
type sharedClientEngine struct {
	artifacts *clientFilteringEngineArtifacts
	key       string
	refCount  int
}

func writeFingerprintInt(w io.Writer, v int) {
	_, _ = io.WriteString(w, strconv.Itoa(v))
	_, _ = w.Write([]byte{0})
}

func writeFingerprintUint32(w io.Writer, v uint32) {
	_, _ = io.WriteString(w, strconv.FormatUint(uint64(v), 10))
	_, _ = w.Write([]byte{0})
}

func writeFingerprintString(w io.Writer, v string) {
	writeFingerprintInt(w, len(v))
	_, _ = io.WriteString(w, v)
}

func writeFingerprintFilter(w io.Writer, f *FilterYAML) {
	writeFingerprintInt(w, int(f.ID))
	writeFingerprintUint32(w, f.checksum)
	writeFingerprintInt(w, f.RulesCount)
	_, _ = io.WriteString(w, f.LastUpdated.UTC().Format(time.RFC3339Nano))
	_, _ = w.Write([]byte{0})
}

func writeFingerprintFilterList(w io.Writer, filters []FilterYAML) {
	enabled := 0
	for i := range filters {
		if filters[i].Enabled {
			enabled++
		}
	}

	writeFingerprintInt(w, enabled)
	for i := range filters {
		f := &filters[i]
		if f.Enabled {
			writeFingerprintFilter(w, f)
		}
	}
}

// clientEngineFingerprint returns a stable fingerprint for an effective client
// filter configuration.  The fingerprint is used to deduplicate compiled
// engines.
func clientEngineFingerprint(
	allowFilters []FilterYAML,
	blockFilters []FilterYAML,
	customRules []string,
	usesGlobalCustomRules bool,
) (key string) {
	h := sha256.New()

	if usesGlobalCustomRules {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}

	writeFingerprintInt(h, len(customRules))
	for _, r := range customRules {
		writeFingerprintString(h, r)
	}

	writeFingerprintFilterList(h, allowFilters)
	writeFingerprintFilterList(h, blockFilters)

	return hex.EncodeToString(h.Sum(nil))
}

// buildClientFilteringEngine builds filtering engines for clientName without
// taking [DNSFilter.clientEngineLock].  The caller must ensure that
// whiteListFilters and filters are not modified concurrently.
func (d *DNSFilter) buildClientFilteringEngine(
	ctx context.Context,
	clientName string,
	whiteListFilters []FilterYAML,
	filters []FilterYAML,
	userRules []string,
) (a *clientFilteringEngineArtifacts, err error) {
	start := time.Now()
	defer func() {
		d.logger.InfoContext(
			ctx,
			"filtering: built client filtering engine",
			"client", clientName,
			"elapsed", time.Since(start),
			slogutil.KeyError, err,
		)
	}()

	// The rule storage reads filter files itself, so the metadata of the filters
	// (name, rules count, checksum, last update) is not needed here.  It is
	// loaded lazily for the UI by [DNSFilter.LoadFilters], which keeps startup
	// from parsing every client filter file twice.
	d.ensureFilterIDs(ctx, whiteListFilters)
	d.ensureFilterIDs(ctx, filters)

	allowFilters := make([]Filter, 0, len(whiteListFilters))
	for _, whitelistFilter := range whiteListFilters {
		if !whitelistFilter.Enabled {
			continue
		}

		whitelistFilter.Filter.FilePath = whitelistFilter.Path(d.conf.DataDir)
		allowFilters = append(allowFilters, whitelistFilter.Filter)
	}

	customRules := userRules
	usesGlobalCustomRules := len(userRules) == 0
	if usesGlobalCustomRules {
		customRules = d.conf.UserRules
	}

	blockFilters := make([]Filter, 0, 1+len(filters))
	blockFilters = append(blockFilters, Filter{
		ID:   rulelist.IDCustom,
		Data: []byte(strings.Join(customRules, "\n")),
	})
	for _, filter := range filters {
		if !filter.Enabled {
			continue
		}

		filter.Filter.FilePath = filter.Path(d.conf.DataDir)
		blockFilters = append(blockFilters, filter.Filter)
	}

	rulesStorage, rulesStorageAllow, hasRuleError := d.loadRuleStorage(ctx, blockFilters, allowFilters)
	if hasRuleError {
		return nil, errors.Error("loading rule storage")
	}

	return &clientFilteringEngineArtifacts{
		rulesStorage:          rulesStorage,
		filteringEngine:       urlfilter.NewDNSEngine(rulesStorage),
		rulesStorageAllow:     rulesStorageAllow,
		filteringEngineAllow:  urlfilter.NewDNSEngine(rulesStorageAllow),
		usesGlobalCustomRules: usesGlobalCustomRules,
	}, nil
}

// installClientFilteringEngine installs prebuilt client filtering artifacts.
// It returns false if an engine for clientName already exists.
func (d *DNSFilter) installClientFilteringEngine(
	clientName string,
	a *clientFilteringEngineArtifacts,
) (installed bool) {
	d.clientEngineLock.Lock()
	defer d.clientEngineLock.Unlock()

	if _, ok := d.clientEngines[clientName]; ok {
		return false
	}

	shared, ok := d.sharedClientEngines[a.key]
	if ok {
		shared.refCount++
	} else {
		shared = &sharedClientEngine{
			artifacts: a,
			key:       a.key,
			refCount:  1,
		}
		d.sharedClientEngines[a.key] = shared
	}

	d.clientEngines[clientName] = shared
	if a.usesGlobalCustomRules {
		d.ClientsGlobalCustomRules[clientName] = true
	} else {
		delete(d.ClientsGlobalCustomRules, clientName)
	}

	return !ok
}

// attachClientToSharedEngine attaches clientName to an existing shared engine
// with the given fingerprint.  It reports whether such an engine existed.
func (d *DNSFilter) attachClientToSharedEngine(
	clientName string,
	key string,
	usesGlobalCustomRules bool,
) (attached bool) {
	d.clientEngineLock.Lock()
	defer d.clientEngineLock.Unlock()

	if _, ok := d.clientEngines[clientName]; ok {
		return true
	}

	shared, ok := d.sharedClientEngines[key]
	if !ok {
		return false
	}

	shared.refCount++
	d.clientEngines[clientName] = shared
	if usesGlobalCustomRules {
		d.ClientsGlobalCustomRules[clientName] = true
	} else {
		delete(d.ClientsGlobalCustomRules, clientName)
	}

	return true
}

// InitForClient builds and installs filtering engines for clientName.  It is
// safe for concurrent use.
func (d *DNSFilter) InitForClient(clientName string, whiteListFilters, filters []FilterYAML, userRules []string) {
	d.buildAndInstallClientFilteringEngine(context.TODO(), ClientFilteringConfig{
		Name:             clientName,
		WhitelistFilters: whiteListFilters,
		Filters:          filters,
		UserRules:        userRules,
	})
}

// ClientFilteringConfig contains the data needed to initialize a client's
// filtering engines.
type ClientFilteringConfig struct {
	Name             string
	WhitelistFilters []FilterYAML
	Filters          []FilterYAML
	UserRules        []string
}

func (d *DNSFilter) buildAndInstallClientFilteringEngine(
	ctx context.Context,
	cfg ClientFilteringConfig,
) {
	if d.HasClientFilteringEngine(cfg.Name) {
		return
	}

	_, _, _ = d.clientEngineInitGroup.Do(cfg.Name, func() (any, error) {
		d.initClientFilteringEngineOnce(ctx, cfg)

		return nil, nil
	})
}

func (d *DNSFilter) initClientFilteringEngineOnce(
	ctx context.Context,
	cfg ClientFilteringConfig,
) {
	if d.HasClientFilteringEngine(cfg.Name) {
		return
	}

	d.ensureFilterIDs(ctx, cfg.WhitelistFilters)
	d.ensureFilterIDs(ctx, cfg.Filters)

	usesGlobalCustomRules := len(cfg.UserRules) == 0
	customRules := cfg.UserRules
	if usesGlobalCustomRules {
		customRules = d.conf.UserRules
	}

	key := clientEngineFingerprint(
		cfg.WhitelistFilters,
		cfg.Filters,
		customRules,
		usesGlobalCustomRules,
	)

	if d.attachClientToSharedEngine(cfg.Name, key, usesGlobalCustomRules) {
		return
	}

	a, err := d.buildClientFilteringEngine(
		ctx,
		cfg.Name,
		cfg.WhitelistFilters,
		cfg.Filters,
		cfg.UserRules,
	)
	if err != nil {
		d.logger.ErrorContext(
			ctx,
			"filtering: init client filtering failed",
			"client", cfg.Name,
			slogutil.KeyError, err,
		)

		return
	}

	a.key = key
	if !d.installClientFilteringEngine(cfg.Name, a) {
		a.close(ctx, d.logger)
	}
}

// InitForClients builds and installs filtering engines for clients.  Builds run
// concurrently with bounded parallelism, while installation is serialized under
// the client engine lock.
func (d *DNSFilter) InitForClients(ctx context.Context, clients []ClientFilteringConfig) {
	if len(clients) == 0 {
		return
	}

	start := time.Now()
	limit := max(1, min(runtime.GOMAXPROCS(0), len(clients)))

	d.logger.InfoContext(
		ctx,
		"filtering: initializing client filtering engines",
		"count", len(clients),
		"workers", limit,
	)

	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup

	for _, c := range clients {
		c := c
		wg.Add(1)
		sem <- struct{}{}

		go func(cfg ClientFilteringConfig) {
			defer wg.Done()
			defer func() { <-sem }()

			d.buildAndInstallClientFilteringEngine(ctx, cfg)
		}(c)
	}

	wg.Wait()

	d.logger.InfoContext(
		ctx,
		"filtering: finished initializing client filtering engines",
		"count", len(clients),
		"workers", limit,
		"elapsed", time.Since(start),
	)
}

func deduplicateFilters(filters []FilterYAML) (deduplicated []FilterYAML) {
	urls := container.NewMapSet[string]()
	lastIdx := 0

	for _, filter := range filters {
		if !urls.Has(filter.URL) {
			urls.Add(filter.URL)
			filters[lastIdx] = filter
			lastIdx++
		}
	}

	return filters[:lastIdx]
}

func deduplicateClientFilters(filters []ClientFilterYAML) (deduplicated []ClientFilterYAML) {
	urls := container.NewMapSet[string]()
	lastIdx := 0

	for _, filter := range filters {
		if !urls.Has(filter.URL) {
			urls.Add(filter.URL)
			filters[lastIdx] = filter
			lastIdx++
		}
	}

	return filters[:lastIdx]
}

// tryRefreshFilters is like [refreshFilters], but backs down if the update is
// already going on.
//
// TODO(e.burkov):  Get rid of the concurrency pattern which requires the
// [sync.Mutex.TryLock].
func (d *DNSFilter) tryRefreshFilters(block, allow, force bool, clientName *string) (updated int, isNetworkErr, ok bool) {
	if ok = d.refreshLock.TryLock(); !ok {
		return 0, false, false
	}
	defer d.refreshLock.Unlock()

	updated, isNetworkErr = d.refreshFiltersIntl(block, allow, force, clientName)

	return updated, isNetworkErr, ok
}

// listsToUpdate returns the slice of filter lists that could be updated.
func (d *DNSFilter) listsToUpdate(filters *[]FilterYAML, force bool) (toUpd []FilterYAML) {
	now := time.Now()

	d.conf.filtersMu.RLock()
	defer d.conf.filtersMu.RUnlock()

	for i := range *filters {
		flt := &(*filters)[i] // otherwise we will be operating on a copy

		if !flt.Enabled {
			continue
		}

		if !force {
			exp := flt.LastUpdated.Add(time.Duration(d.conf.FiltersUpdateIntervalHours) * time.Hour)
			if now.Before(exp) {
				continue
			}
		}

		toUpd = append(toUpd, FilterYAML{
			ID:       flt.ID,
			URL:      flt.URL,
			Name:     flt.Name,
			checksum: flt.checksum,
		})
	}

	return toUpd
}

// refreshFiltersArray updates the filters array and returns the number of
// filters that have been refreshed.  updateFlags is true if filter data has
// changed.
func (d *DNSFilter) refreshFiltersArray(
	ctx context.Context,
	filters *[]FilterYAML,
	force bool,
) (updateCount int, updateFilters []FilterYAML, updateFlags []bool, isNetErr bool) {
	updateFilters = d.listsToUpdate(filters, force)
	if len(updateFilters) == 0 {
		return 0, nil, nil, false
	}

	failNum, updateFlags := d.updateFilterList(ctx, updateFilters)
	if failNum == len(updateFilters) {
		return 0, nil, nil, true
	}

	d.conf.filtersMu.Lock()
	defer d.conf.filtersMu.Unlock()

	updateCount = d.syncUpdatedFilters(ctx, filters, updateFilters, updateFlags)

	return updateCount, updateFilters, updateFlags, false
}

// updateFilterList updates each filter in updateFilters and returns the number
// of failures and the updateFlags slice aligned with updateFilters indicating
// whether each filter's data changed.
func (d *DNSFilter) updateFilterList(
	ctx context.Context,
	updateFilters []FilterYAML,
) (failNum int, updateFlags []bool) {
	for i := range updateFilters {
		uf := &updateFilters[i]
		updated, err := d.Update(uf)
		updateFlags = append(updateFlags, updated)
		if err != nil {
			failNum++
			d.logger.ErrorContext(ctx, "updating filter", "id", uf.ID, slogutil.KeyError, err)
		}
	}

	return failNum, updateFlags
}

// syncUpdatedFilters syncs updated filters back to the original filters slice
// and returns the updateCount.  filters must not be nil.  updateFlags must
// align with updateFilters.  d.conf.filtersMu must be locked.
func (d *DNSFilter) syncUpdatedFilters(
	ctx context.Context,
	filters *[]FilterYAML,
	updateFilters []FilterYAML,
	updateFlags []bool,
) (updateCount int) {
	for i := range updateFilters {
		uf := &updateFilters[i]
		updated := updateFlags[i]

		for k := range *filters {
			f := &(*filters)[k]
			if f.ID != uf.ID || f.URL != uf.URL {
				continue
			}

			f.LastUpdated = uf.LastUpdated
			if !updated {
				continue
			}

			d.logger.InfoContext(
				ctx,
				"updated filter",
				"id", f.ID,
				"rules_count", uf.RulesCount,
				"prev_rules_count", f.RulesCount,
			)

			f.Name = uf.Name
			f.RulesCount = uf.RulesCount
			f.checksum = uf.checksum
			updateCount++
		}
	}

	return updateCount
}

// refreshClientFilterIntl refresh client filter if necesssary
func (d *DNSFilter) refreshClientFilterIntl(client *string, force bool, updNum *int, lists *[]FilterYAML, toUpd *[]bool, isNetErr *bool) {
	if client != nil {
		clientFilters := ToFilterYAML(d.conf.ClientsFilters, *client)
		if len(clientFilters) > 0 {
			updNumC, listsC, toUpdC, isNetErrC := d.refreshFiltersArray(context.TODO(), &clientFilters, force)
			*updNum += updNumC
			*lists = append(*lists, listsC...)
			*toUpd = append(*toUpd, toUpdC...)
			*isNetErr = *isNetErr || isNetErrC
			if updNumC > 0 {
				d.cleanClientFilteringEngine(listsC)
			}
		}
	}
}

// cleanClientFilteringEngine removes affected client filtering engines after a
// client filter update and schedules a background rebuild for active clients.
func (d *DNSFilter) cleanClientFilteringEngine(updatedClientFilters []FilterYAML) {
	updatedIDs := make(map[rules.ListID]struct{}, len(updatedClientFilters))
	for i := range updatedClientFilters {
		updatedIDs[updatedClientFilters[i].ID] = struct{}{}
	}

	names := d.invalidateClientEnginesByFilterIDs(updatedIDs)
	if len(names) == 0 {
		return
	}

	d.rebuildInvalidatedClientEngines(context.TODO(), names)
}

func (d *DNSFilter) invalidateClientEnginesByFilterIDs(
	updatedIDs map[rules.ListID]struct{},
) (names []string) {
	affected := make(map[string]struct{})
	for i := range d.conf.ClientsFilters {
		clientFtl := &d.conf.ClientsFilters[i]
		if _, ok := updatedIDs[clientFtl.ID]; !ok {
			continue
		}

		for clientName := range clientFtl.Names {
			if _, ok := affected[clientName]; ok {
				continue
			}

			affected[clientName] = struct{}{}
			d.logger.InfoContext(
				context.TODO(),
				"filtering: clean client filtering engine for client after update filter",
				"client", clientName,
				"filter_name", clientFtl.Names[clientName],
				"filter_id", clientFtl.ID,
			)
			d.DeleteClientFtlEngine(clientName)
		}
	}

	names = make([]string, 0, len(affected))
	for name := range affected {
		names = append(names, name)
	}

	return names
}

func (d *DNSFilter) rebuildInvalidatedClientEngines(ctx context.Context, clientNames []string) {
	if d.conf.RebuildInvalidatedClients == nil || len(clientNames) == 0 {
		return
	}

	d.conf.RebuildInvalidatedClients(ctx, clientNames)
}

// refreshFiltersIntl checks filters and updates them if necessary.  If force is
// true, it ignores the filter.LastUpdated field value.
// client nil mean skip client filter update __ALL__ mean update all other is sepecifi
//
// Algorithm:
//
//  1. Get the list of filters to be updated.  For each filter, run the download
//     and checksum check operation.  Store downloaded data in a temporary file
//     inside data/filters directory
//
//  2. For each filter, if filter data hasn't changed, just set new update time
//     on file.  Otherwise, rename the temporary file (<temp> -> 1.txt).  Note
//     that this method works only on Unix systems.  On Windows, don't pass
//     files to filtering, pass the whole data.
//
// refreshFiltersIntl returns the number of updated filters.  It also returns
// true if there was a network error and nothing could be updated.\
//
// TODO(a.garipov, e.burkov): What the hell?
func (d *DNSFilter) refreshFiltersIntl(block, allow, force bool, client *string) (int, bool) {
	ctx := context.TODO()
	updNum := 0
	d.logger.DebugContext(ctx, "starting update")
	defer func() {
		d.logger.DebugContext(ctx, "finished update", "updated", updNum)
	}()

	var lists []FilterYAML
	var toUpd []bool
	isNetErr := false

	if block {
		updNum, lists, toUpd, isNetErr = d.refreshFiltersArray(ctx, &d.conf.Filters, force)
	}
	if allow {
		updNumAl, listsAl, toUpdAl, isNetErrAl := d.refreshFiltersArray(
			ctx,
			&d.conf.WhitelistFilters,
			force,
		)

		updNum += updNumAl
		lists = append(lists, listsAl...)
		toUpd = append(toUpd, toUpdAl...)
		isNetErr = isNetErr || isNetErrAl
	}
	d.refreshClientFilterIntl(client, force, &updNum, &lists, &toUpd, &isNetErr)

	if isNetErr {
		return 0, true
	}

	if updNum == 0 {
		return 0, false
	}

	d.EnableFilters(false)

	for i := range lists {
		if toUpd[i] {
			removeOldFilterFile(ctx, d.logger, lists[i].Path(d.conf.DataDir))
		}
	}

	return updNum, false
}

// removeOldFilterFile deletes the old filter file and logs any error at the
// appropriate level.  l must not be nil.
func removeOldFilterFile(ctx context.Context, l *slog.Logger, fltPath string) {
	err := os.Remove(fltPath + ".old")
	if err == nil {
		return
	}

	lvl := slog.LevelWarn
	if errors.Is(err, os.ErrNotExist) {
		lvl = slog.LevelDebug
	}

	l.Log(ctx, lvl, "removing old filter", "path", fltPath, slogutil.KeyError, err)
}

// Update refreshes filter's content and a/mtimes of it's file.
func (d *DNSFilter) Update(filter *FilterYAML) (b bool, err error) {
	ctx := context.TODO()

	b, err = d.updateIntl(ctx, filter)
	filter.LastUpdated = time.Now()
	if !b {
		chErr := os.Chtimes(
			filter.Path(d.conf.DataDir),
			filter.LastUpdated,
			filter.LastUpdated,
		)
		if chErr != nil {
			d.logger.ErrorContext(ctx, "changing last modified time", slogutil.KeyError, chErr)
		}
	}

	return b, err
}

// updateIntl updates the flt rewriting it's actual file.  It returns true if
// the actual update has been performed.  flt must not be nil.
func (d *DNSFilter) updateIntl(ctx context.Context, flt *FilterYAML) (ok bool, err error) {
	d.logger.DebugContext(ctx, "downloading update for filter", "id", flt.ID)

	var res *rulelist.ParseResult

	tmpFile, err := aghrenameio.NewPendingFile(flt.Path(d.conf.DataDir), aghos.DefaultPermFile)
	if err != nil {
		// Don't wrap the error because it's informative enough as is.
		return false, err
	}
	defer func() { err = d.finalizeUpdate(ctx, tmpFile, flt, res, err, ok) }()

	if filepath.IsAbs(flt.URL) {
		// Initialise this variable to avoid any confusion.
		path := flt.URL

		res, err = d.readFromFile(tmpFile, path)
	} else {
		res, err = d.readFromHTTP(tmpFile, flt.URL)
	}

	if err != nil {
		// Don't wrap the error because it's informative enough as is.
		return false, err
	}

	return res.Checksum != flt.checksum, nil
}

// readFromHTTP reads filter data from urlStr via HTTP and parses it into the
// tmpFile file.  tmpFile must not be nil.  urlStr must be a valid URL.
func (d *DNSFilter) readFromHTTP(
	tmpFile aghrenameio.PendingFile,
	urlStr string,
) (res *rulelist.ParseResult, err error) {
	resp, err := d.conf.HTTPClient.Get(urlStr)
	if err != nil {
		// Don't wrap the error because it's informative enough as is.
		return nil, err
	}
	defer func() { err = errors.WithDeferred(err, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("got status code %d, want %d", resp.StatusCode, http.StatusOK)
	}

	bufPtr := d.bufPool.Get()
	defer d.bufPool.Put(bufPtr)

	p := rulelist.NewParser()
	httpBody := ioutil.LimitReader(resp.Body, d.conf.MaxHTTPSize.Bytes())

	return p.Parse(tmpFile, httpBody, *bufPtr)
}

// readFromFile reads filter data from a file located at path and parses it into
// the tmpFile file.  tmpFile must not be nil.  path must be a valid filepath.
func (d *DNSFilter) readFromFile(
	tmpFile aghrenameio.PendingFile,
	path string,
) (res *rulelist.ParseResult, err error) {
	path = filepath.Clean(path)

	if !pathMatchesAny(d.safeFSPatterns, path) {
		return nil, fmt.Errorf("path %q does not match safe patterns", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening file: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, file.Close()) }()

	bufPtr := d.bufPool.Get()
	defer d.bufPool.Put(bufPtr)

	p := rulelist.NewParser()

	return p.Parse(tmpFile, file, *bufPtr)
}

// finalizeUpdate closes and gets rid of temporary file f with filter's content
// according to updated.  It also saves new values of flt's name, rules number
// and checksum if succeeded.
func (d *DNSFilter) finalizeUpdate(
	ctx context.Context,
	file aghrenameio.PendingFile,
	flt *FilterYAML,
	res *rulelist.ParseResult,
	returned error,
	updated bool,
) (err error) {
	id := flt.ID
	if !updated {
		if returned == nil {
			d.logger.DebugContext(ctx, "skipping filter with no changes", "id", id)
		}

		return errors.WithDeferred(returned, file.Cleanup())
	}

	d.logger.InfoContext(ctx, "saving contents", "id", id, "path", flt.Path(d.conf.DataDir))

	err = file.CloseReplace()
	if err != nil {
		return fmt.Errorf("finalizing update: %w", err)
	}

	rulesCount := res.RulesCount
	d.logger.InfoContext(
		ctx,
		"filter updated",
		"id", id,
		"bytes_written", res.BytesWritten,
		"rules_count", rulesCount,
	)

	flt.ensureName(res.Title)
	flt.checksum = res.Checksum
	flt.RulesCount = rulesCount

	return nil
}

// loads filter contents from the file in dataDir
func (d *DNSFilter) load(ctx context.Context, flt *FilterYAML) (err error) {
	fileName := flt.Path(d.conf.DataDir)

	d.logger.DebugContext(ctx, "loading filter", "id", flt.ID, "path", fileName)

	// #nosec G304 -- Assume that fileName is always within DataDir.
	file, err := os.Open(fileName)
	if errors.Is(err, os.ErrNotExist) {
		// Do nothing, file doesn't exist.
		return nil
	} else if err != nil {
		return fmt.Errorf("opening filter file: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, file.Close()) }()

	st, err := file.Stat()
	if err != nil {
		return fmt.Errorf("getting filter file stat: %w", err)
	}

	if !flt.LastUpdated.IsZero() && st.ModTime().Equal(flt.LastUpdated) {
		return nil
	}

	d.logger.DebugContext(ctx, "filter file", "id", flt.ID, "path", fileName, "len", st.Size())

	bufPtr := d.bufPool.Get()
	defer d.bufPool.Put(bufPtr)

	p := rulelist.NewParser()
	res, err := p.Parse(io.Discard, file, *bufPtr)
	if err != nil {
		return fmt.Errorf("parsing filter file: %w", err)
	}

	flt.ensureName(res.Title)
	flt.RulesCount, flt.checksum, flt.LastUpdated = res.RulesCount, res.Checksum, st.ModTime()

	return nil
}

// loads filter contents from the file in dataDir
func (d *DNSFilter) loadClientFilter(flt *ClientFilterYAML) (err error) {
	fileName := flt.Path(d.conf.DataDir)
	ctx := context.TODO()
	d.logger.DebugContext(ctx, "filtering: loading filter", "id", flt.ID, "file", fileName)

	file, err := os.Open(fileName)
	if errors.Is(err, os.ErrNotExist) {
		// Do nothing, file doesn't exist.
		return nil
	} else if err != nil {
		return fmt.Errorf("opening filter file: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, file.Close()) }()

	st, err := file.Stat()
	if err != nil {
		return fmt.Errorf("getting filter file stat: %w", err)
	}

	if !flt.LastUpdated.IsZero() && st.ModTime().Equal(flt.LastUpdated) {
		return nil
	}

	d.logger.DebugContext(ctx, "filtering: file info", "file", fileName, "id", flt.ID, "length", st.Size())

	bufPtr := d.bufPool.Get()
	defer d.bufPool.Put(bufPtr)

	p := rulelist.NewParser()
	res, err := p.Parse(io.Discard, file, *bufPtr)
	if err != nil {
		return fmt.Errorf("parsing filter file: %w", err)
	}

	flt.ensureName(res.Title)
	flt.RulesCount, flt.checksum, flt.LastUpdated = res.RulesCount, res.Checksum, st.ModTime()

	return nil
}

// EnableFilters enables filters.
func (d *DNSFilter) EnableFilters(async bool) {
	d.conf.filtersMu.RLock()
	defer d.conf.filtersMu.RUnlock()

	d.enableFiltersLocked(context.TODO(), async)
}

// enableFiltersLocked enables filters under the conf.filtersMu lock.
func (d *DNSFilter) enableFiltersLocked(ctx context.Context, async bool) {
	filters := make([]Filter, 1, len(d.conf.Filters)+len(d.conf.WhitelistFilters)+1)
	filters[0] = Filter{
		ID:   rulelist.IDCustom,
		Data: []byte(strings.Join(d.conf.UserRules, "\n")),
	}

	for _, filter := range d.conf.Filters {
		if !filter.Enabled {
			continue
		}

		filters = append(filters, Filter{
			ID:       filter.ID,
			FilePath: filter.Path(d.conf.DataDir),
		})
	}

	var allowFilters []Filter
	for _, filter := range d.conf.WhitelistFilters {
		if !filter.Enabled {
			continue
		}

		allowFilters = append(allowFilters, Filter{
			ID:       filter.ID,
			FilePath: filter.Path(d.conf.DataDir),
		})
	}

	err := d.setFilters(ctx, filters, allowFilters, async)
	if err != nil {
		d.logger.ErrorContext(ctx, "enabling filters", slogutil.KeyError, err)
	}

	d.SetEnabled(d.conf.FilteringEnabled)
}

// ApplyAdditionalFiltering enhances the provided filtering settings with
// blocked services and client-specific configurations.
func (d *DNSFilter) ApplyAdditionalFiltering(cliAddr netip.Addr, clientID string, setts *Settings) {
	d.ApplyGlobalFiltering(cliAddr, setts)
	d.applyClientFiltering(clientID, cliAddr, setts)
	d.ApplyClientBlockedServices(setts)
}

// ApplyGlobalFiltering applies the global filtering settings to setts.  It
// doesn't apply any client-specific settings.
func (d *DNSFilter) ApplyGlobalFiltering(cliAddr netip.Addr, setts *Settings) {
	setts.ClientIP = cliAddr

	d.ApplyBlockedServices(setts)
}

// ApplyClientBlockedServices applies the blocked services of the client whose
// settings are in setts, overriding the global ones.  It is a no-op when the
// client uses the global blocked services.
func (d *DNSFilter) ApplyClientBlockedServices(setts *Settings) {
	if setts.BlockedServices == nil {
		return
	}

	// TODO(e.burkov):  Get rid of this crutch.
	setts.ServicesRules = nil
	setts.ServicesMatcher = nil
	svcs := setts.BlockedServices.IDs
	if setts.BlockedServices.Schedule.Contains(time.Now()) {
		return
	}

	d.applyCompiledBlockedServices(setts, svcs)
}
