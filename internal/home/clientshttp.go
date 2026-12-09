package home

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/client" // Import the constants package
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
	"github.com/AdguardTeam/golibs/log"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// clientJSON is a common structure used by several handlers to deal with
// clients.  Some of the fields are only necessary in one or two handlers and
// are thus made pointers with an omitempty tag.
//
// TODO(a.garipov): Consider using nullbool and an optional string here?  Or
// split into several structs?
type clientJSON struct {
	// Disallowed, if non-nil and false, means that the client's IP is
	// allowed.  Otherwise, the IP is blocked.
	Disallowed *bool `json:"disallowed,omitempty"`

	// DisallowedRule is the rule due to which the client is disallowed.
	// If Disallowed is true and this string is empty, the client IP is
	// disallowed by the "allowed IP list", that is it is not included in
	// the allowlist.
	DisallowedRule *string `json:"disallowed_rule,omitempty"`

	// WHOIS is the filtered WHOIS data of a client.
	WHOIS          *whois.Info                 `json:"whois_info,omitempty"`
	SafeSearchConf *filtering.SafeSearchConfig `json:"safe_search,omitempty"`

	// Schedule is blocked services schedule for every day of the week.
	Schedule *schedule.Weekly `json:"blocked_services_schedule,omitempty"`

	Name string `json:"name"`

	// BlockedServices is the names of blocked services.
	BlockedServices *[]string               `json:"blocked_services,omitempty"`
	IDs             *[]string               `json:"ids,omitempty"`
	Tags            *[]string               `json:"tags,omitempty"`
	Filters         *[]filtering.FilterJSON `json:"filters,omitempty"`
	WhitelistFilter *[]filtering.FilterJSON `json:"whitelist_filters,omitempty"`
	UserRules       *[]string               `json:"user_rules,omitempty"`
	Upstreams       *[]string               `json:"upstreams,omitempty"`

	FilteringEnabled         *bool `json:"filtering_enabled,omitempty"`
	ParentalEnabled          *bool `json:"parental_enabled,omitempty"`
	SafeBrowsingEnabled      *bool `json:"safebrowsing_enabled,omitempty"`
	ECHDisabled              *bool `json:"disable_ech,omitempty"`
	UseGlobalBlockedServices *bool `json:"use_global_blocked_services,omitempty"`
	UseGlobalSettings        *bool `json:"use_global_settings,omitempty"`
	UseGlobalFilters         *bool `json:"use_global_filters,omitempty"`

	IgnoreQueryLog   aghalg.NullBool `json:"ignore_querylog,omitempty"`
	IgnoreStatistics aghalg.NullBool `json:"ignore_statistics,omitempty"`

	UpstreamsCacheSize    uint32          `json:"upstreams_cache_size,omitempty"`
	UpstreamsCacheEnabled aghalg.NullBool `json:"upstreams_cache_enabled,omitempty"`
}

// runtimeClientJSON is a JSON representation of the [client.Runtime].
type runtimeClientJSON struct {
	WHOIS *whois.Info `json:"whois_info"`

	IP     netip.Addr    `json:"ip"`
	Name   string        `json:"name"`
	Source client.Source `json:"source"`
}

// clientListJSON contains lists of persistent clients, runtime clients and also
// supported tags.
type clientListJSON struct {
	Clients        []*clientJSON       `json:"clients"`
	RuntimeClients []runtimeClientJSON `json:"auto_clients"`
	Tags           []string            `json:"supported_tags"`
}

// clientsListDHCPUpdateInterval is the minimum interval between DHCP runtime
// client refreshes triggered by the clients list API.  This throttling is an
// intentional performance tradeoff: DHCP-sourced runtime clients on
// GET /control/clients may be stale for up to this interval until refreshed by
// a later list request.
const clientsListDHCPUpdateInterval = 30 * time.Second

// whoisOrEmpty returns a WHOIS client information or a pointer to an empty
// struct.  Frontend expects a non-nil value.
func whoisOrEmpty(r *client.Runtime) (info *whois.Info) {
	info = r.WHOIS()
	if info != nil {
		return info
	}

	return &whois.Info{}
}

// handleGetClients is the handler for GET /control/clients HTTP API.
func (clients *clientsContainer) handleGetClients(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	clients.lock.Lock()
	now := time.Now()
	needDHCPUpdate := clients.lastDHCPUpdate.IsZero() ||
		now.Sub(clients.lastDHCPUpdate) >= clientsListDHCPUpdateInterval
	if needDHCPUpdate {
		// Claim the refresh window to prevent duplicate concurrent updates.
		clients.lastDHCPUpdate = now
	}
	clients.lock.Unlock()

	if needDHCPUpdate {
		clients.storage.UpdateDHCP(ctx)

		clients.lock.Lock()
		clients.lastDHCPUpdate = time.Now()
		clients.lock.Unlock()
	}

	persist := make([]*client.Persistent, 0)
	clients.storage.RangeByName(func(c *client.Persistent) (cont bool) {
		clone := c.ShallowClone()
		clone.Filters = slices.Clone(c.Filters)
		clone.WhitelistFilters = slices.Clone(c.WhitelistFilters)
		clone.UserRules = slices.Clone(c.UserRules)
		persist = append(persist, clone)

		return true
	})

	data := clientListJSON{
		Clients: make([]*clientJSON, 0, len(persist)),
	}

	for _, c := range persist {
		data.Clients = append(data.Clients, clientToJSON(c, true))
	}

	clients.storage.RangeRuntime(func(rc *client.Runtime) (cont bool) {
		src, host := rc.Info()
		data.RuntimeClients = append(data.RuntimeClients, runtimeClientJSON{
			WHOIS:  whoisOrEmpty(rc),
			Name:   host,
			Source: src,
			IP:     rc.Addr(),
		})

		return true
	})

	data.Tags = clients.storage.AllowedTags()

	aghhttp.WriteJSONResponseOK(ctx, clients.logger, w, r, data)
}

// handleGetClients is the handler for GET /control/clients HTTP API.
func (clients *clientsContainer) handleGetClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	data := clientJSON{}
	clientName := r.URL.Query().Get("name")

	if clientName == "" {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, fmt.Errorf("missing required parameter name"))
		return
	}

	clients.lock.Lock()
	defer clients.lock.Unlock()
	if client, ok := clients.storage.FindByName(clientName); ok {
		data = *clientToJSON(client, true)
	} else {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, fmt.Errorf("client %s not found", clientName))
	}

	aghhttp.WriteJSONResponseOK(ctx, clients.logger, w, r, data)
}

// handleGetClientStats is the handler for GET /control/clients/stats HTTP API.
func (clients *clientsContainer) handleGetClientStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clientName := r.URL.Query().Get("name")
	if clientName == "" {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, fmt.Errorf("missing required parameter name"))
		return
	}

	clients.lock.Lock()
	clientObj, ok := clients.storage.FindByName(clientName)
	clients.lock.Unlock()
	if !ok {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, fmt.Errorf("client %s not found", clientName))
		return
	}

	ids := clientObj.Identifiers()

	// Use the new GetStatsByIDs method from stats.StatsCtx
	statsCtx := globalContext.stats.(*stats.StatsCtx)
	if !ok || statsCtx == nil {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, fmt.Errorf("stats module is not available"))
		return
	}

	result, err := statsCtx.GetStatsByIDs(ids)
	if err != nil {
		aghhttp.WriteJSONResponseError(ctx, clients.logger, w, r, err)
		return
	}

	aghhttp.WriteJSONResponseOK(ctx, clients.logger, w, r, result)
}

// handleClearClientCache is the handler for POST /control/clients/cache_clear
// HTTP API.
func (clients *clientsContainer) handleClearClientCache(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := clients.logger

	cj := clientJSON{}
	err := json.NewDecoder(r.Body).Decode(&cj)
	if err != nil {
		aghhttp.ErrorAndLog(
			ctx,
			l,
			r,
			w,
			http.StatusBadRequest,
			"failed to process request body: %s",
			err,
		)

		return
	}

	if cj.Name == "" {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "client's name must be non-empty")

		return
	}

	if !clients.storage.ClearUpstreamCacheByName(cj.Name) {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "Client not found")

		return
	}

	aghhttp.OK(ctx, l, w)
}

// ensureBool ensure *bool variable to bool
func ensureBool(boolVal *bool) bool {
	if boolVal == nil {
		return false
	}
	return *boolVal
}

// ensureListFilterJSON ensure *[]filtering.FilterJSON variable to []filtering.FilterJSON
func ensureListFilterJSON(filters *[]filtering.FilterJSON) []filtering.FilterJSON {
	if filters == nil {
		return []filtering.FilterJSON{}
	}
	return *filters
}

// ensureStrings ensure *[]string variable to []string
func ensureStrings(strings *[]string) []string {
	if strings == nil {
		return []string{}
	}
	return *strings
}

// jsonToClient converts JSON object to persistent client object if there are no
// errors.
func (clients *clientsContainer) jsonToClient(
	ctx context.Context,
	cj clientJSON,
) (c *client.Persistent, err error) {
	c = &client.Persistent{}
	err = initPersistentFromJSON(c, cj)
	if err != nil {
		// Don't wrap the error since it's informative enough as is.
		return nil, err
	}

	err = c.SetIDs(ensureStrings(cj.IDs))
	if err != nil {
		// Don't wrap the error since it's informative enough as is.
		return nil, err
	}

	c.Name = cj.Name
	c.Tags = ensureStrings(cj.Tags)
	c.Upstreams = ensureStrings(cj.Upstreams)
	c.UseOwnSettings = !ensureBool(cj.UseGlobalSettings)
	c.FilteringEnabled = ensureBool(cj.FilteringEnabled)
	c.ParentalEnabled = ensureBool(cj.ParentalEnabled)
	c.SafeBrowsingEnabled = ensureBool(cj.SafeBrowsingEnabled)
	c.ECHDisabled = ensureBool(cj.ECHDisabled)
	c.UseOwnBlockedServices = !ensureBool(cj.UseGlobalBlockedServices)
	c.UseGlobalFilters = ensureBool(cj.UseGlobalFilters)
	c.UserRules = ensureStrings(cj.UserRules)
	for _, fj := range ensureListFilterJSON(cj.Filters) {
		c.Filters = append(c.Filters, fj.ToFilterYAML())
	}
	for _, fj := range ensureListFilterJSON(cj.WhitelistFilter) {
		c.WhitelistFilters = append(c.WhitelistFilters, fj.ToFilterYAML())
	}

	c.SafeSearchConf = cmp.Or(cj.SafeSearchConf, &filtering.SafeSearchConfig{})

	if c.SafeSearchConf.Enabled {
		logger := clients.baseLogger.With(
			slogutil.KeyPrefix, safesearch.LogPrefix,
			safesearch.LogKeyClient, c.Name,
		)
		var ss *safesearch.Default
		ss, err = safesearch.NewDefault(ctx, &safesearch.DefaultConfig{
			Logger:         logger,
			ServicesConfig: c.SafeSearchConf,
			ClientName:     c.Name,
			CacheSize:      clients.safeSearchCacheSize,
			CacheTTL:       clients.safeSearchCacheTTL,
		})
		if err != nil {
			return nil, fmt.Errorf("creating safesearch for client %q: %w", c.Name, err)
		}

		c.SafeSearch = ss
	}

	return c, nil
}

// initPersistentFromJSON initializes c values from the JSON for the following
// fields:
//   - [client.Persistent.BlockedServices]
//   - [client.Persistent.IgnoreQueryLog]
//   - [client.Persistent.IgnoreStatistics]
//   - [client.Persistent.UpstreamsCacheEnabled]
//   - [client.Persistent.UpstreamsCacheSize]
//
// c must not be nil.
func initPersistentFromJSON(c *client.Persistent, cj clientJSON) (err error) {
	if cj.IgnoreQueryLog != aghalg.NBNull {
		c.IgnoreQueryLog = cj.IgnoreQueryLog == aghalg.NBTrue
	}

	if cj.IgnoreStatistics != aghalg.NBNull {
		c.IgnoreStatistics = cj.IgnoreStatistics == aghalg.NBTrue
	}

	if cj.UpstreamsCacheEnabled != aghalg.NBNull {
		c.UpstreamsCacheEnabled = cj.UpstreamsCacheEnabled == aghalg.NBTrue
		c.UpstreamsCacheSize = cj.UpstreamsCacheSize
	}

	c.BlockedServices, err = copyBlockedServices(cj.Schedule, ensureStrings(cj.BlockedServices))
	if err != nil {
		return fmt.Errorf("invalid blocked services: %w", err)
	}

	return nil
}

// copyBlockedServices converts a JSON blocked services to an internal blocked
// services.
func copyBlockedServices(
	sch *schedule.Weekly,
	svcStrs []string,
) (svcs *filtering.BlockedServices, err error) {
	var weekly *schedule.Weekly
	if sch != nil {
		weekly = sch.Clone()
	} else {
		weekly = schedule.EmptyWeekly()
	}

	svcs = &filtering.BlockedServices{
		Schedule: weekly,
		IDs:      svcStrs,
	}

	err = svcs.Validate()
	if err != nil {
		return nil, fmt.Errorf("validating blocked services: %w", err)
	}

	return svcs, nil
}

// clientToJSON converts persistent client object to JSON object.
func clientToJSON(c *client.Persistent, isFull bool) (cj *clientJSON) {
	if !isFull {
		ids := c.Identifiers()
		return &clientJSON{
			Name: c.Name,
			IDs:  &ids,
		}
	}
	ctx := context.TODO()
	safeSearchConf := c.SafeSearchConf
	allowfiltersJSON := make([]filtering.FilterJSON, 0, len(c.WhitelistFilters))
	blockedfiltersJSON := make([]filtering.FilterJSON, 0, len(c.Filters))
	globalContext.filters.LoadFilters(ctx, c.WhitelistFilters)
	globalContext.filters.LoadFilters(ctx, c.Filters)
	for _, filter := range c.WhitelistFilters {
		allowfiltersJSON = append(allowfiltersJSON, filtering.FilterToJSON(filter))
	}
	for _, filter := range c.Filters {
		blockedfiltersJSON = append(blockedfiltersJSON, filtering.FilterToJSON(filter))
	}

	useGlobalSettings := !c.UseOwnSettings
	useGlobalBlockedServices := !c.UseOwnBlockedServices
	ids := c.Identifiers()

	return &clientJSON{
		Name:                c.Name,
		IDs:                 &ids,
		Tags:                &c.Tags,
		Filters:             &blockedfiltersJSON,
		WhitelistFilter:     &allowfiltersJSON,
		UserRules:           &c.UserRules,
		UseGlobalSettings:   &useGlobalSettings,
		UseGlobalFilters:    &c.UseGlobalFilters,
		FilteringEnabled:    &c.FilteringEnabled,
		ParentalEnabled:     &c.ParentalEnabled,
		SafeSearchConf:      safeSearchConf,
		SafeBrowsingEnabled: &c.SafeBrowsingEnabled,
		ECHDisabled:         &c.ECHDisabled,

		UseGlobalBlockedServices: &useGlobalBlockedServices,

		Schedule:        c.BlockedServices.Schedule,
		BlockedServices: &c.BlockedServices.IDs,

		Upstreams: &c.Upstreams,

		IgnoreQueryLog:   aghalg.BoolToNullBool(c.IgnoreQueryLog),
		IgnoreStatistics: aghalg.BoolToNullBool(c.IgnoreStatistics),

		UpstreamsCacheSize:    c.UpstreamsCacheSize,
		UpstreamsCacheEnabled: aghalg.BoolToNullBool(c.UpstreamsCacheEnabled),
	}
}

func appendClientFilter(addedFiltersIndexs []int, filtersYAML []filtering.FilterYAML, clientName string) {
	if len(addedFiltersIndexs) > 0 {
		// Download new filter
		for index, fy := range filtersYAML {
			if slices.Contains(addedFiltersIndexs, index) {
				fy := fy
				globalContext.filters.AssignUniqueFilterID(&fy)
				ok, _ := globalContext.filters.Update(&fy)
				if ok {
					names := map[string]string{}
					names[clientName] = fy.Name
					cfy := filtering.ClientFilterYAML{FilterYAML: &fy, Names: names}
					config.Filtering.ClientsFilters = append(config.Filtering.ClientsFilters, cfy)
				}
			}
		}
	}
}

// handleAddClient is the handler for POST /control/clients/add HTTP API.
func (clients *clientsContainer) handleAddClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := clients.logger

	cj := clientJSON{}
	err := json.NewDecoder(r.Body).Decode(&cj)
	if err != nil {
		aghhttp.ErrorAndLog(
			ctx,
			l,
			r,
			w,
			http.StatusBadRequest,
			"failed to process request body: %s",
			err,
		)

		return
	}

	c, err := clients.jsonToClient(ctx, cj)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "%s", err)

		return
	}
	emptyFilters := []filtering.FilterYAML{}
	var addedFiltersIndexs []int
	c.Filters, addedFiltersIndexs, _ = clients.checkAddedFilters(emptyFilters, c.Filters, c)
	var addedFiltersIndexsWhitelist []int
	c.WhitelistFilters, addedFiltersIndexsWhitelist, _ = clients.checkAddedFilters(emptyFilters, c.WhitelistFilters, c)
	appendClientFilter(addedFiltersIndexs, c.Filters, c.Name)
	appendClientFilter(addedFiltersIndexsWhitelist, c.WhitelistFilters, c.Name)

	c.UID = client.NewUID()
	err = clients.storage.Add(ctx, c)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "%s", err)

		return
	}

	clients.ensureClientDNSFtl(c)
	clients.confModifier.Apply(ctx)
}

// handleDelClient is the handler for POST /control/clients/delete HTTP API.
func (clients *clientsContainer) handleDelClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := clients.logger

	cj := clientJSON{}
	err := json.NewDecoder(r.Body).Decode(&cj)
	if err != nil {
		aghhttp.ErrorAndLog(
			ctx,
			l,
			r,
			w,
			http.StatusBadRequest,
			"failed to process request body: %s",
			err,
		)

		return
	}

	if len(cj.Name) == 0 {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "client's name must be non-empty")

		return
	}

	if !clients.storage.RemoveByName(ctx, cj.Name) {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "Client not found")

		return
	}

	clients.bulkUpdateClientFilters(&cj.Name)
	if globalContext.filters != nil {
		globalContext.filters.DeleteClientFtlEngine(cj.Name)
	}

	clients.confModifier.Apply(ctx)
}

// updateJSON contains the name and data of the updated persistent client.
type updateJSON struct {
	Name string     `json:"name"`
	Data clientJSON `json:"data"`
}

// Check filters exist in a list
func existsFilters(filter filtering.FilterYAML, listFilters []filtering.FilterYAML) (isExists bool, filterName string, isEnabled bool) {
	isExists = false
	for _, fj := range listFilters {
		if filter.ID == fj.ID && filter.URL == fj.URL {
			isExists = true
			filterName = fj.Name
			isEnabled = fj.Enabled
			break
		}
	}
	return isExists, filterName, isEnabled
}

// findExistingClientFilter searches for an existing client filter by URL and updates it.
func findExistingClientFilter(
	filterURL string,
	filterName string,
	filterEnabled bool,
	clientName string,
) (found bool, clientFilter filtering.FilterYAML) {
	for _, cfj := range config.ClientsFilters {
		if filterURL == cfj.URL {
			clientFtl := *cfj.FilterYAML
			clientFtl.Name = filterName
			clientFtl.Enabled = filterEnabled
			cfj.Names[clientName] = filterName
			return true, clientFtl
		}
	}
	return false, filtering.FilterYAML{}
}

// processNewFilter validates and processes a new filter that doesn't exist in client filters.
func processNewFilter(fj filtering.FilterYAML) (valid bool) {
	err := globalContext.filters.ValidateFilterURL(fj.URL)
	return err == nil
}

// checkFilterChanges checks if there are any changes between old and new filters.
func checkFilterChanges(oldFilters, newFilters []filtering.FilterYAML) bool {
	return !slices.EqualFunc(oldFilters, newFilters, func(fy1, fy2 filtering.FilterYAML) bool {
		return fy1.ID == fy2.ID && fy1.Enabled == fy2.Enabled
	})
}

func (clients *clientsContainer) checkAddedFilters(
	oldFilters []filtering.FilterYAML,
	newFilters []filtering.FilterYAML,
	client *client.Persistent,
) (
	validFilters []filtering.FilterYAML,
	addedFiltersIndexs []int,
	hasFilterChange bool,
) {
	for _, fj := range newFilters {
		found, clientFtl := findExistingClientFilter(fj.URL, fj.Name, fj.Enabled, client.Name)
		if found {
			validFilters = append(validFilters, clientFtl)
			continue
		}

		if processNewFilter(fj) {
			hasFilterChange = true
			addedFiltersIndexs = append(addedFiltersIndexs, len(validFilters))
			validFilters = append(validFilters, fj)
		}
	}

	if !hasFilterChange {
		hasFilterChange = checkFilterChanges(oldFilters, newFilters)
	}

	globalContext.filters.LoadFilters(context.TODO(), validFilters)
	return validFilters, addedFiltersIndexs, hasFilterChange
}

// bulkDeleteClientFilter bulk delete useless client filter
func (clients *clientsContainer) bulkDeleteClientFilter(needDeleteIdx []int) (hasDeletedFilter bool) {
	deletedFilter := 0
	for _, deleteIdx := range needDeleteIdx {
		adjustedDeleteIdx := deleteIdx - deletedFilter
		deleted := config.Filtering.ClientsFilters[adjustedDeleteIdx]
		config.Filtering.ClientsFilters = slices.Delete(config.Filtering.ClientsFilters, adjustedDeleteIdx, adjustedDeleteIdx+1)
		p := deleted.Path(config.Filtering.DataDir)
		err := os.Remove(p)
		if err != nil {
			log.Error("Can not remove filter file %s", p)
		}
		deletedFilter = deletedFilter + 1
		hasDeletedFilter = true
	}
	return hasDeletedFilter
}

// updateClientsFiltersByClient update clients filter by client list
func (clients *clientsContainer) updateClientsFiltersByClient(fy *filtering.ClientFilterYAML, needDelete, shoudEnable *bool) {
	clients.storage.RangeByName(func(c *client.Persistent) (cont bool) {
		isExistFilters, filterName, isEnabled := existsFilters(*fy.FilterYAML, c.Filters)
		isExistWhitelistFilter, wFilterName, isEnabledWhiteList := existsFilters(*fy.FilterYAML, c.WhitelistFilters)
		if !isExistFilters && !isExistWhitelistFilter {
			delete(fy.Names, c.Name)
			return true
		}

		*needDelete = false
		if isExistFilters {
			fy.Names[c.Name] = filterName
		}
		if isExistWhitelistFilter {
			fy.Names[c.Name] = wFilterName
		}
		*shoudEnable = !c.UseGlobalFilters && (isEnabled || isEnabledWhiteList)
		return true
	})
}

// bulkUpdateClientFilters delete or disable filter that does not used or enabled by any client
func (clients *clientsContainer) bulkUpdateClientFilters(delClientName *string) {
	var needDeleteIdx []int
	for idx, fy := range config.Filtering.ClientsFilters {
		fy := fy
		needDelete := true
		shoudEnable := false
		if delClientName != nil {
			delete(fy.Names, *delClientName)
		}
		clients.updateClientsFiltersByClient(&fy, &needDelete, &shoudEnable)
		fy.Enabled = shoudEnable
		if needDelete {
			needDeleteIdx = append(needDeleteIdx, idx)
		}
	}
	clients.bulkDeleteClientFilter(needDeleteIdx)
}

// handleUpdateClient is the handler for POST /control/clients/update HTTP API.
//
// TODO(s.chzhen):  Accept updated parameters instead of whole structure.
func (clients *clientsContainer) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := clients.logger

	dj := updateJSON{}
	err := json.NewDecoder(r.Body).Decode(&dj)
	if err != nil {
		aghhttp.ErrorAndLog(
			ctx,
			l,
			r,
			w,
			http.StatusBadRequest,
			"failed to process request body: %s",
			err,
		)

		return
	}

	if len(dj.Name) == 0 {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "Invalid request")

		return
	}

	c, err := clients.jsonToClient(ctx, dj.Data)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "%s", err)

		return
	}
	var prev *client.Persistent
	var ok bool

	func() {
		clients.lock.Lock()
		defer clients.lock.Unlock()

		prev, ok = clients.storage.FindByName(dj.Name)
	}()

	if !ok {
		aghhttp.ErrorAndLog(ctx, clients.logger, r, w, http.StatusBadRequest, "client not found")

		return
	}

	var addedFiltersIndexs []int
	var hasFilterChange bool
	c.Filters, addedFiltersIndexs, hasFilterChange = clients.checkAddedFilters(prev.Filters, c.Filters, c)
	var addedFiltersIndexsWhitelist []int
	var hasWhiteListFilterChange bool
	c.WhitelistFilters, addedFiltersIndexsWhitelist, hasWhiteListFilterChange = clients.checkAddedFilters(prev.WhitelistFilters, c.WhitelistFilters, c)
	appendClientFilter(addedFiltersIndexs, c.Filters, c.Name)
	appendClientFilter(addedFiltersIndexsWhitelist, c.WhitelistFilters, c.Name)

	err = clients.storage.Update(ctx, dj.Name, c)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "%s", err)

		return
	}
	var delClientName *string

	if c.Name != prev.Name {
		// Name changed remove old name from client filter
		delClientName = &prev.Name
	}

	clients.bulkUpdateClientFilters(delClientName)
	clients.updateClientDNSFtl(*prev, *c, hasFilterChange, hasWhiteListFilterChange, !slices.Equal(prev.UserRules, c.UserRules))
	clients.confModifier.Apply(ctx)
}

// ensureClientDNSFtl builds the filtering engine of c when c uses its own
// filters.  It is a no-op for clients that use global filters and for clients
// whose engine is already built.  Building it ahead of the first query keeps
// filter-file I/O and the engine write lock off the DNS query path.
func (clients *clientsContainer) ensureClientDNSFtl(c *client.Persistent) {
	if globalContext.filters == nil || c.UseGlobalFilters {
		return
	}

	globalContext.filters.InitForClient(c.Name, c.WhitelistFilters, c.Filters, c.UserRules)
}

// initAllClientDNSFtl builds the filtering engines of persistent clients that
// use their own filters and have recent DNS activity.  It must be called after
// the filtering module is created and after the DNS server starts serving
// queries.  Inactive clients are skipped to avoid wasting startup CPU and
// memory; on-demand builds in the DNS query path remain the correctness
// fallback.
func (clients *clientsContainer) initAllClientDNSFtl(ctx context.Context) {
	if globalContext.filters == nil || clients.storage == nil {
		return
	}

	// RangeByName holds the storage lock while calling the callback, so collect
	// the clients first and build the engines afterwards.
	cs := make([]*client.Persistent, 0, clients.storage.Size())
	clients.storage.RangeByName(func(c *client.Persistent) (cont bool) {
		cs = append(cs, c)

		return true
	})

	candidates := make([]*client.Persistent, 0, len(cs))
	for _, c := range cs {
		if c.UseGlobalFilters {
			continue
		}

		candidates = append(candidates, c)
	}

	if len(candidates) == 0 {
		return
	}

	active, err := clients.recentlyActiveClients(candidates)
	if err != nil {
		log.Info("filtering: warming all client filtering engines: %s", err)
	} else {
		log.Info(
			"filtering: warming recently active client filtering engines: active=%d inactive=%d",
			len(active),
			len(candidates)-len(active),
		)
		candidates = active
	}

	slices.SortStableFunc(candidates, func(a, b *client.Persistent) int {
		return cmp.Compare(clientFilterWarmupCost(a), clientFilterWarmupCost(b))
	})

	cfgs := make([]filtering.ClientFilteringConfig, 0, len(candidates))
	for _, c := range candidates {
		cfgs = append(cfgs, filtering.ClientFilteringConfig{
			Name:             c.Name,
			WhitelistFilters: c.WhitelistFilters,
			Filters:          c.Filters,
			UserRules:        c.UserRules,
		})
	}

	globalContext.filters.InitForClients(ctx, cfgs)
}

// clientFilterWarmupCost returns a rough build-cost estimate for sorting client
// warmup.  Lighter clients should warm first to reduce time-to-ready when
// warmup workers are constrained.
func clientFilterWarmupCost(c *client.Persistent) (cost int) {
	return len(c.Filters) + len(c.WhitelistFilters) + len(c.UserRules)
}

// rebuildInvalidatedClientEngines rebuilds invalidated client filtering engines
// for recently active custom-filter clients.  Inactive clients are skipped and
// will be rebuilt on demand when they receive DNS traffic.
func (clients *clientsContainer) rebuildInvalidatedClientEngines(
	_ context.Context,
	clientNames []string,
) {
	if globalContext.filters == nil || clients.storage == nil || len(clientNames) == 0 {
		return
	}

	names := slices.Clone(clientNames)
	go clients.rebuildInvalidatedClientEnginesAsync(names)
}

func (clients *clientsContainer) rebuildInvalidatedClientEnginesAsync(clientNames []string) {
	ctx := context.Background()

	candidates := clients.collectInvalidatedClientCandidates(clientNames)
	if len(candidates) == 0 {
		return
	}

	active, err := clients.recentlyActiveClients(candidates)
	if err != nil {
		log.Info("filtering: rebuilding all invalidated client filtering engines: %s", err)
	} else {
		log.Info(
			"filtering: rebuilding recently active invalidated client filtering engines: active=%d inactive=%d",
			len(active),
			len(candidates)-len(active),
		)
		candidates = active
	}

	slices.SortStableFunc(candidates, func(a, b *client.Persistent) int {
		return cmp.Compare(clientFilterWarmupCost(a), clientFilterWarmupCost(b))
	})

	cfgs := make([]filtering.ClientFilteringConfig, 0, len(candidates))
	for _, c := range candidates {
		cfgs = append(cfgs, filtering.ClientFilteringConfig{
			Name:             c.Name,
			WhitelistFilters: c.WhitelistFilters,
			Filters:          c.Filters,
			UserRules:        c.UserRules,
		})
	}

	globalContext.filters.InitForClients(ctx, cfgs)
}

func (clients *clientsContainer) collectInvalidatedClientCandidates(
	clientNames []string,
) (candidates []*client.Persistent) {
	seen := make(map[string]struct{}, len(clientNames))
	clients.storage.RangeByName(func(c *client.Persistent) (cont bool) {
		if !c.UseGlobalFilters {
			seen[c.Name] = struct{}{}
		}

		return true
	})

	candidates = make([]*client.Persistent, 0, len(clientNames))
	for _, name := range clientNames {
		if _, ok := seen[name]; !ok {
			continue
		}

		c, ok := clients.storage.FindByName(name)
		if !ok || c.UseGlobalFilters {
			continue
		}

		candidates = append(candidates, c)
	}

	return candidates
}

// recentlyActiveClients returns clients from candidates that have recent DNS
// activity according to statistics.  It returns an error when statistics are
// unavailable, in which case callers should fall back to warming all
// candidates.
func (clients *clientsContainer) recentlyActiveClients(
	candidates []*client.Persistent,
) (active []*client.Persistent, err error) {
	if globalContext.stats == nil {
		return nil, fmt.Errorf("statistics are unavailable")
	}

	ids := make([]string, 0, len(candidates)*2)
	for _, c := range candidates {
		ids = append(ids, clientStatsIDs(c)...)
	}

	hits, err := globalContext.stats.GetStatsByIDs(ids)
	if err != nil {
		return nil, err
	}

	active = make([]*client.Persistent, 0, len(candidates))
	for _, c := range candidates {
		if clientHasRecentActivity(c, hits) {
			active = append(active, c)
		}
	}

	return active, nil
}

// clientStatsIDs returns identifiers that can appear in statistics for c.
func clientStatsIDs(c *client.Persistent) (ids []string) {
	ids = make([]string, 0, 1+len(c.ClientIDs)+len(c.IPs)+len(c.Subnets))
	ids = append(ids, c.Name)

	for _, id := range c.ClientIDs {
		ids = append(ids, string(id))
	}

	for _, ip := range c.IPs {
		ids = append(ids, ip.String())
	}

	for _, subnet := range c.Subnets {
		ids = append(ids, subnet.String())
	}

	return ids
}

// clientHasRecentActivity reports whether any identifier of c has recent
// activity in hits.
func clientHasRecentActivity(c *client.Persistent, hits map[string]uint64) (ok bool) {
	if hits[c.Name] > 0 {
		return true
	}

	for _, id := range c.ClientIDs {
		if hits[string(id)] > 0 {
			return true
		}
	}

	for _, ip := range c.IPs {
		if hits[ip.String()] > 0 {
			return true
		}
	}

	for _, subnet := range c.Subnets {
		if hits[subnet.String()] > 0 {
			return true
		}
	}

	return false
}

// updateClientDNSFtl Update DNSFilter for client
func (clients *clientsContainer) updateClientDNSFtl(prev, c client.Persistent, hasFilterChange, hasWhiteListFilterChange, hasUserRulesChange bool) {
	if globalContext.filters == nil {
		return
	}
	ok := globalContext.filters.HasClientFilteringEngine(prev.Name)
	if ok {
		if !prev.UseGlobalFilters && c.UseGlobalFilters {
			// Client disable custom filter
			globalContext.filters.DeleteClientFtlEngine(c.Name)
		} else if c.Name != prev.Name {
			// Client change name
			globalContext.filters.RenameClientEngine(prev.Name, c.Name)
		} else if hasFilterChange || hasWhiteListFilterChange || hasUserRulesChange {
			globalContext.filters.DeleteClientFtlEngine(c.Name)
			globalContext.filters.InitForClient(c.Name, c.WhitelistFilters, c.Filters, c.UserRules)
		}
	}

	// A client that switched from global filters to its own, or one whose
	// engine was invalidated, needs an engine before the next query.
	clients.ensureClientDNSFtl(&c)
}

// findClient returns available information about a client by params from the
// client's storage or access settings.  idStr is the string representation of
// typed params.  params must not be nil.  cj is guaranteed to be non-nil.
func (clients *clientsContainer) findClient(
	idStr string,
	params *client.FindParams,
) (cj *clientJSON) {
	c, ok := clients.storage.Find(params)
	if !ok {
		return clients.findRuntime(idStr, params)
	}

	cj = clientToJSON(c, false)
	disallowed, rule, whois := clients.clientChecker.IsBlockedClientWithWHOIS(
		params.RemoteIP,
		string(params.ClientID),
		false,
	)
	cj.Disallowed = &disallowed
	cj.WHOIS = whois

	if disallowed && rule != "" {
		// Since "disallowed_rule" is omitted from JSON unless present, it
		// should only be set when the client is actually blocked.
		cj.DisallowedRule = &rule
	}

	return cj
}

// searchQueryJSON is a request to the POST /control/clients/search HTTP API.
//
// TODO(s.chzhen):  Add UIDs.
type searchQueryJSON struct {
	Clients []searchClientJSON `json:"clients"`
}

// searchClientJSON is a part of [searchQueryJSON] that contains a string
// representation of the client's IP address, CIDR, MAC address, or ClientID.
type searchClientJSON struct {
	ID string `json:"id"`
}

// clientSearchItem is a parsed client search request item.
type clientSearchItem struct {
	params client.FindParams
	id     string
	idx    int
}

// collectClientSearchItems parses client search requests and returns valid
// items in the original order.
func collectClientSearchItems(
	ctx context.Context,
	l *slog.Logger,
	qs []searchClientJSON,
) (items []clientSearchItem) {
	items = make([]clientSearchItem, 0, len(qs))
	for i, c := range qs {
		idStr := c.ID
		params := client.FindParams{}
		if err := params.Set(idStr); err != nil {
			l.DebugContext(ctx, "searching client", "id", idStr, slogutil.KeyError, err)

			continue
		}

		items = append(items, clientSearchItem{
			idx:    i,
			id:     idStr,
			params: params,
		})
	}

	return items
}

// lookupClientSearchItems resolves search items and returns per-index results.
func (clients *clientsContainer) lookupClientSearchItems(
	items []clientSearchItem,
	total int,
) (results []map[string]*clientJSON, present []bool) {
	results = make([]map[string]*clientJSON, total)
	present = make([]bool, total)
	if len(items) == 0 {
		return results, present
	}

	limit := min(len(items), 8)
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, it := range items {
		it := it
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			results[it.idx] = map[string]*clientJSON{
				it.id: clients.findClient(it.id, &it.params),
			}
			present[it.idx] = true
		}()
	}
	wg.Wait()

	return results, present
}

// handleSearchClient is the handler for the POST /control/clients/search HTTP
// API.
func (clients *clientsContainer) handleSearchClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := clients.logger

	q := searchQueryJSON{}
	err := json.NewDecoder(r.Body).Decode(&q)
	if err != nil {
		aghhttp.ErrorAndLog(
			ctx,
			l,
			r,
			w,
			http.StatusBadRequest,
			"failed to process request body: %s",
			err,
		)

		return
	}

	items := collectClientSearchItems(ctx, l, q.Clients)
	results, present := clients.lookupClientSearchItems(items, len(q.Clients))

	data := make([]map[string]*clientJSON, 0, len(items))
	for i := range results {
		if present[i] {
			data = append(data, results[i])
		}
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, data)
}

// findRuntime looks up the IP in runtime and temporary storages, like
// /etc/hosts tables, DHCP leases, or blocklists.  params must not be nil.  cj
// is guaranteed to be non-nil.
func (clients *clientsContainer) findRuntime(
	idStr string,
	params *client.FindParams,
) (cj *clientJSON) {
	var host string
	whois := &whois.Info{}

	ip := params.RemoteIP
	rc := clients.storage.ClientRuntime(ip)
	if rc != nil {
		_, host = rc.Info()
		whois = whoisOrEmpty(rc)
	}

	// Check the DNS server's blocked IP list regardless of whether a runtime
	// client was found or not.  This is because it's still possible that the
	// runtime client associated with the IP address was stored previously, but
	// then the server was reloaded.
	//
	// See https://github.com/AdguardTeam/AdGuardHome/issues/2428.
	disallowed, rule, whoisInfo := clients.clientChecker.IsBlockedClientWithWHOIS(ip, string(params.ClientID), false)

	var disallowedRule *string
	if disallowed && rule != "" {
		// Since "disallowed_rule" is omitted from JSON unless present, it
		// should only be set when the client is actually blocked.
		disallowedRule = &rule
	}

	if whoisInfo != nil {
		whois = whoisInfo
	}

	return &clientJSON{
		Name:           host,
		IDs:            &[]string{idStr},
		WHOIS:          whois,
		Disallowed:     &disallowed,
		DisallowedRule: disallowedRule,
	}
}

// registerWebHandlers registers HTTP handlers.
func (clients *clientsContainer) registerWebHandlers() {
	clients.httpReg.Register(http.MethodGet, "/control/clients", clients.handleGetClients)
	clients.httpReg.Register(http.MethodGet, "/control/clients/detail", clients.handleGetClient)
	clients.httpReg.Register(http.MethodGet, "/control/clients/stats", clients.handleGetClientStats)
	clients.httpReg.Register(http.MethodPost, "/control/clients/cache_clear", clients.handleClearClientCache)
	clients.httpReg.Register(http.MethodPost, "/control/clients/add", clients.handleAddClient)
	clients.httpReg.Register(http.MethodPost, "/control/clients/delete", clients.handleDelClient)
	clients.httpReg.Register(http.MethodPost, "/control/clients/update", clients.handleUpdateClient)
	clients.httpReg.Register(http.MethodPost, "/control/clients/search", clients.handleSearchClient)
}
