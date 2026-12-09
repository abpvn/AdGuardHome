import type { DnsAnswer } from './dnsAnswer';
import type { DnsQuestion } from './dnsQuestion';
import type { FilteringReason } from './filteringReason';
import type { QueryLogItemClient } from './queryLogItemClient';
import type { QueryLogItemClientProto } from './queryLogItemClientProto';
import type { ResultRule } from './resultRule';

/**
 * Query log item
 */
export interface QueryLogItem {
    answer?: DnsAnswer[];
    /** Answer from upstream server (optional) */
    original_answer?: DnsAnswer[];
    /** Defines if the response has been served from cache. */
    cached?: boolean;
    /** Upstream URL starting with tcp://, tls://, https://, or with an IP address. */
    upstream?: string;
    /** If true, the response had the Authenticated Data (AD) flag set. */
    answer_dnssec?: boolean;
    /** If true, ECH parameters were removed from HTTPS/SVCB answers by the Bypass ECH (Anti-DPI) setting. */
    ech_stripped?: boolean;
    /** The client's IP address. */
    client?: string;
    /** The ClientID, if provided in DoH, DoQ, or DoT. */
    client_id?: string;
    client_info?: QueryLogItemClient;
    client_proto?: QueryLogItemClientProto;
    /** The IP network defined by an EDNS Client-Subnet option in the request message if any. */
    ecs?: string;
    elapsedMs?: string;
    question?: DnsQuestion;
    is_clients_filtered?: boolean;
    /** Applied rules. */
    rules?: ResultRule[];
    reason?: FilteringReason;
    /** Set if reason=FilteredBlockedService */
    service_name?: string;
    /** DNS response status */
    status?: string;
    /** DNS request processing start time */
    time?: string;
}
