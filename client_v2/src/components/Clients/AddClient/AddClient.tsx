import { createMemo, createEffect, createSignal, Show } from 'solid-js';
import { useNavigate, useLocation } from '@solidjs/router';
import cn from 'clsx';

import intl from 'panel/common/intl';
import { Input } from 'panel/common/controls/Input';
import { Select } from 'panel/common/controls/Select';
import type { IOption } from 'panel/lib/helpers/utils';
import { Textarea } from 'panel/common/controls/Textarea';
import { Button } from 'panel/common/ui/Button';
import { PageLoader } from 'panel/common/ui/Loader';
import { SettingLink } from 'panel/common/ui/SettingLink';
import { SwitchGroup } from 'panel/common/ui/SettingsGroup';
import { ConfirmDialog } from 'panel/common/ui/ConfirmDialog';
import {
    clientFormState,
    updateClientFormField,
    clearClientForm,
    saveClient,
    setFormErrors,
} from 'panel/stores/clientForm';
import { dashboardState } from 'panel/stores/dashboard';
import { clearClientCache } from 'panel/stores/clients';
import { useInitClientFormFromRoute } from 'panel/hooks/useInitClientFormFromRoute';
import { validateUpstreams, validateCacheSize } from 'panel/helpers/validators';
import { RoutePath, Paths } from 'panel/components/Routes/Paths';
import theme from 'panel/lib/theme';

import { ClientsHeader } from './blocks/ClientsHeader';
import { Identifiers } from './blocks/Identifiers/Identifiers';

import s from './AddClient.module.pcss';

export const AddClient = () => {
    const navigate = useNavigate();
    const location = useLocation();

    const isReady = useInitClientFormFromRoute();

    const [nameError, setNameError] = createSignal<string | undefined>();
    const [cacheSizeError, setCacheSizeError] = createSignal<string | undefined>();
    const [upstreamsError, setUpstreamsError] = createSignal<string | undefined>();
    const [showClearCacheConfirm, setShowClearCacheConfirm] = createSignal(false);

    createEffect(() => {
        const formErrors = clientFormState.formErrors;
        setNameError(typeof formErrors.name === 'string' ? formErrors.name : undefined);
        setCacheSizeError(
            typeof formErrors.upstreams_cache_size === 'string'
                ? formErrors.upstreams_cache_size
                : undefined,
        );
        setUpstreamsError(
            typeof formErrors.upstreams === 'string' ? formErrors.upstreams : undefined,
        );
    });

    const handleNameChange = (e: Event) => {
        const value = (e.target as HTMLInputElement).value;
        updateClientFormField({ field: 'name', value });
        setNameError(undefined);
    };
    createEffect(() => {
        const searchParams = new URLSearchParams(location.search);
        const id = searchParams.get('id');

        if (!id || clientFormState.mode !== 'add') {
            return;
        }

        updateClientFormField({ field: 'ids', value: [id] });
    });

    const isEdit = createMemo(() => clientFormState.mode === 'edit');

    const canShowClearCache = createMemo(
        () =>
            isEdit() &&
            clientFormState.upstreams_cache_enabled &&
            Number(clientFormState.upstreams_cache_size) > 0,
    );

    const handleCancel = () => {
        clearClientForm();
        navigate(Paths.Clients);
    };

    const handleSave = async () => {
        const err = validateUpstreams(clientFormState.upstreams);
        if (err) {
            setFormErrors({ ...clientFormState.formErrors, upstreams: err });
            return;
        }
        const result = await saveClient();
        if (result) {
            navigate(Paths.Clients);
        }
    };

    const handleUseGlobalSettings = (e: Event) => {
        updateClientFormField({
            field: 'use_global_settings',
            value: (e.target as HTMLInputElement).checked,
        });
    };

    const handleUpstreamsCacheEnabled = (e: Event) => {
        updateClientFormField({
            field: 'upstreams_cache_enabled',
            value: (e.target as HTMLInputElement).checked,
        });
    };

    const handleIgnoreFieldToggle =
        (field: 'ignore_querylog' | 'ignore_statistics') => (e: Event) => {
            updateClientFormField({ field, value: (e.target as HTMLInputElement).checked });
        };

    const handleUpstreamsBlur = () => {
        const err = validateUpstreams(clientFormState.upstreams);
        if (err) {
            setFormErrors({ ...clientFormState.formErrors, upstreams: err });
        }
    };

    const handleUpstreamsChange = (e: Event) => {
        updateClientFormField({
            field: 'upstreams',
            value: (e.target as HTMLTextAreaElement).value,
        });
        setUpstreamsError(undefined);
    };

    const handleCacheSizeChange = (e: Event) => {
        const raw = (e.target as HTMLInputElement).value;
        const value = raw === '' ? '' : parseInt(raw, 10);
        updateClientFormField({ field: 'upstreams_cache_size', value });
        setCacheSizeError(undefined);
    };

    const handleCacheSizeBlur = () => {
        if (!clientFormState.upstreams_cache_enabled) return;
        const err = validateCacheSize(clientFormState.upstreams_cache_size, true);
        setCacheSizeError(err);
        if (err) {
            setFormErrors({ ...clientFormState.formErrors, upstreams_cache_size: err });
        }
    };

    const tagOptions = createMemo(() =>
        (dashboardState.supportedTags || []).map((tag: string) => ({
            label: tag,
            value: tag,
        })),
    );

    const tagValue = createMemo(() =>
        clientFormState.tags.map((t: string) => ({ label: t, value: t })),
    );

    const handleTagChange = (selected: IOption<string> | IOption<string>[] | null) => {
        const tags = Array.isArray(selected) ? selected.map((s) => s.value) : [];
        updateClientFormField({ field: 'tags', value: tags });
    };

    const protectionRoute = createMemo(() =>
        isEdit() ? RoutePath.ClientsEditProtection : RoutePath.ClientsProtection,
    );

    const blockedServicesRoute = createMemo(() =>
        isEdit() ? RoutePath.ClientsEditBlockedServices : RoutePath.ClientsBlockedServices,
    );

    const dnsBlocklistsRoute = createMemo(() =>
        isEdit() ? RoutePath.ClientsEditDnsBlocklists : RoutePath.ClientsDnsBlocklists,
    );

    const dnsAllowlistsRoute = createMemo(() =>
        isEdit() ? RoutePath.ClientsEditDnsAllowlists : RoutePath.ClientsDnsAllowlists,
    );

    const customRulesRoute = createMemo(() =>
        isEdit() ? RoutePath.ClientsEditCustomRules : RoutePath.ClientsCustomRules,
    );

    const routeProps = createMemo(() =>
        isEdit() ? { clientName: encodeURIComponent(clientFormState.originalName) } : undefined,
    );

    const handleUseGlobalFilters = (e: Event) => {
        updateClientFormField({
            field: 'use_global_filters',
            value: (e.target as HTMLInputElement).checked,
        });
    };

    return (
        <div class={cn(theme.layout.container, s.containerOverride)} data-testid="client-form">
            <ClientsHeader currentTitle={intl.getMessage('clients_add')} />

            <div class={cn(theme.layout.containerIn, theme.layout.containerIn_one_col)}>
                <Show when={clientFormState.processingSave || !isReady()}>
                    <PageLoader />
                </Show>

                <Show when={!clientFormState.processingSave && isReady()}>
                    <div class={s.fieldGroupInput}>
                        <Input
                            id="client-name"
                            data-testid="client-form-name"
                            type="text"
                            value={clientFormState.name}
                            onChange={handleNameChange}
                            onInput={handleNameChange}
                            placeholder={intl.getMessage('clients_add_placeholder')}
                            label={intl.getMessage('clients_add_name')}
                            size="large"
                            error={!!nameError()}
                            errorMessage={nameError()}
                            isClearable
                        />
                    </div>

                    <div class={s.section}>
                        <Identifiers />
                    </div>

                    <div class={s.section}>
                        <div class={cn(theme.text.t2, theme.text.semibold, s.fieldLabel)}>
                            {intl.getMessage('clients_tags')}
                        </div>
                        <div class={cn(theme.text.t3, s.fieldDesc)}>
                            {intl.getMessage('clients_tags_desc', {
                                a: (text: string) => (
                                    <a
                                        href="https://adguard-dns.io/kb/general/dns-filtering-syntax/#ctag"
                                        target="_blank"
                                        rel="noopener noreferrer"
                                    >
                                        {text}
                                    </a>
                                ),
                            })}
                        </div>
                        <Select
                            options={tagOptions()}
                            value={tagValue()}
                            onChange={handleTagChange}
                            placeholder={intl.getMessage('clients_tags_placeholder')}
                            isMulti
                            size="responsive"
                            height="big"
                            closeMenuOnSelect={false}
                            isSearchable
                        />
                    </div>

                    <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                        {intl.getMessage('settings')}
                    </h2>

                    <SwitchGroup
                        id="use-global-settings"
                        title={intl.getMessage('clients_use_global_settings')}
                        description={intl.getMessage('clients_use_global_settings_desc')}
                        checked={clientFormState.use_global_settings}
                        onChange={handleUseGlobalSettings}
                    />

                    <SettingLink
                        to={protectionRoute()}
                        linkProps={routeProps()}
                        title={intl.getMessage('clients_protection')}
                        description={intl.getMessage('clients_protection_desc')}
                        disabled={clientFormState.use_global_settings}
                    />

                    <SettingLink
                        to={blockedServicesRoute()}
                        linkProps={routeProps()}
                        title={intl.getMessage('blocked_services')}
                        description={intl.getMessage('blocked_services_desc')}
                    />

                    <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                        {intl.getMessage('filters')}
                    </h2>

                    <SwitchGroup
                        id="use-global-filters"
                        title={intl.getMessage('use_global_filters')}
                        checked={clientFormState.use_global_filters}
                        onChange={handleUseGlobalFilters}
                    />

                    <SettingLink
                        to={dnsBlocklistsRoute()}
                        linkProps={routeProps()}
                        title={intl.getMessage('dns_blocklists')}
                        disabled={clientFormState.use_global_filters}
                    />

                    <SettingLink
                        to={dnsAllowlistsRoute()}
                        linkProps={routeProps()}
                        title={intl.getMessage('dns_allowlists')}
                        disabled={clientFormState.use_global_filters}
                    />

                    <SettingLink
                        to={customRulesRoute()}
                        linkProps={routeProps()}
                        title={intl.getMessage('custom_filtering_rules')}
                        disabled={clientFormState.use_global_filters}
                    />

                    <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                        {intl.getMessage('clients_logs_and_statistics')}
                    </h2>

                    <SwitchGroup
                        id="ignore-querylog"
                        title={intl.getMessage('clients_dont_log')}
                        checked={clientFormState.ignore_querylog}
                        onChange={handleIgnoreFieldToggle('ignore_querylog')}
                    />

                    <SwitchGroup
                        id="ignore-statistics"
                        title={intl.getMessage('clients_dont_collect_stats')}
                        checked={clientFormState.ignore_statistics}
                        onChange={handleIgnoreFieldToggle('ignore_statistics')}
                    />

                    <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                        {intl.getMessage('upstream_dns_servers_title')}
                    </h2>

                    <div class={s.section}>
                        <Textarea
                            id="client-upstreams"
                            value={clientFormState.upstreams}
                            onChange={handleUpstreamsChange}
                            onBlur={handleUpstreamsBlur}
                            placeholder={intl.getMessage('upstream_dns_placeholder')}
                            label={intl.getMessage('clients_upstreams_desc')}
                            rows={4}
                            errorMessage={upstreamsError()}
                            highlightComments
                        />
                    </div>

                    <SwitchGroup
                        id="use-dns-cache"
                        title={intl.getMessage('clients_use_dns_cache')}
                        checked={clientFormState.upstreams_cache_enabled}
                        onChange={handleUpstreamsCacheEnabled}
                    >
                        {clientFormState.upstreams_cache_enabled && (
                            <Input
                                id="dns-cache-size"
                                type="number"
                                value={String(clientFormState.upstreams_cache_size)}
                                onChange={handleCacheSizeChange}
                                onInput={handleCacheSizeChange}
                                onBlur={handleCacheSizeBlur}
                                placeholder={intl.getMessage('clients_dns_cache_size_placeholder')}
                                label={intl.getMessage('clients_dns_cache_size')}
                                size="large"
                                error={!!cacheSizeError()}
                                errorMessage={cacheSizeError()}
                            />
                        )}
                    </SwitchGroup>

                    <Show when={canShowClearCache()}>
                        <div class={s.clearCacheRow}>
                            <Button
                                variant="secondary"
                                size="small"
                                onClick={() => setShowClearCacheConfirm(true)}
                                data-testid="clients_clear_cache"
                                class={s.clearCacheButton}
                            >
                                {intl.getMessage('clear_cache')}
                            </Button>
                        </div>
                    </Show>

                    <div class={s.actions}>
                        <Button
                            variant="primary"
                            size="small"
                            onClick={handleSave}
                            disabled={clientFormState.processingSave}
                            data-testid="client-form-save"
                            class={s.actionButton}
                        >
                            {intl.getMessage('save_btn')}
                        </Button>
                        <Button
                            variant="secondary"
                            size="small"
                            onClick={handleCancel}
                            data-testid="client-form-cancel"
                            class={s.actionButton}
                        >
                            {intl.getMessage('cancel_btn')}
                        </Button>
                    </div>
                </Show>
            </div>

            <Show when={showClearCacheConfirm()}>
                <ConfirmDialog
                    text={intl.getMessage('confirm_client_dns_cache_clear', {
                        key: clientFormState.name,
                    })}
                    buttonText={intl.getMessage('clear_cache')}
                    cancelText={intl.getMessage('cancel')}
                    buttonVariant="danger"
                    onClose={() => setShowClearCacheConfirm(false)}
                    onConfirm={() => {
                        clearClientCache(clientFormState.name);
                        setShowClearCacheConfirm(false);
                    }}
                />
            </Show>
        </div>
    );
};
