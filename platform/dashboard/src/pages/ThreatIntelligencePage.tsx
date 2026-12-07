// Threat Intelligence screen.
//
// 2026-12-04: the main table is now the threat-intel matches on real ARM
// alerts (GET /api/threat-intel/matches, backend/threat_intel_matches.py):
// alert id, detection id, matched indicator, where the verdict came from
// (M4: abuse.ch MalwareBazaar / ThreatFox / URLhaus, OTX as context) and the
// public abuse.ch pages for the indicator. Alerts raised before provider
// answers were recorded show only the indicator, and say so. Matches from
// M4's MOCK mode are labelled as mock data, never as live abuse.ch intel.
//
// The older table below is the VirusTotal/OpenSearch lookup cache (task
// B1.2). The live pipeline no longer writes to it; it is kept for history.
import { useNavigate } from 'react-router-dom';

import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { ReputationBadge, SeverityBadge, Tag } from '../components/Badges';
import { useThreatIntel, useThreatIntelMatches } from '../lib/queries';
import type { ThreatIntelMatch, ThreatIntelProviderAnswer, ThreatIntelServiceHit } from '../lib/types';

const SERVICE_LABEL: Record<string, string> = {
  malwarebazaar: 'MalwareBazaar',
  threatfox: 'ThreatFox',
  urlhaus: 'URLhaus',
};

function short(value: string | null | undefined, n = 16): string {
  if (!value) return '—';
  return value.length > n ? `${value.slice(0, n)}…` : value;
}

function hitFacts(h: ThreatIntelServiceHit): string {
  const facts: string[] = [];
  if (h.signature) facts.push(`signature ${h.signature}`);
  if (h.file_type) facts.push(`file type ${h.file_type}`);
  if (h.first_seen) facts.push(`first seen ${h.first_seen}`);
  if (h.ioc_count != null) facts.push(`${h.ioc_count} IOC record${h.ioc_count === 1 ? '' : 's'}`);
  if (h.confidence_level != null) facts.push(`confidence ${h.confidence_level}%`);
  if (h.url_count != null) facts.push(`${h.url_count} URLs (${h.urls_online ?? 0} online)`);
  if (h.note) facts.push(h.note);
  return facts.join(' · ');
}

function ProviderLines({ provider }: { provider: ThreatIntelProviderAnswer }) {
  const services = Object.entries(provider.services ?? {});
  return (
    <div style={{ marginBottom: 6 }}>
      <b>{provider.provider}</b>{' '}
      <span className="mut">
        {provider.status}
        {provider.score != null && provider.status === 'hit' ? ` · score ${provider.score}` : ''}
        {provider.error ? ` · error: ${provider.error}` : ''}
      </span>
      {services.length > 0 ? (
        services.map(([name, hit]) => (
          <div key={name} className="mut" style={{ fontSize: 12, paddingLeft: 10 }}>
            {SERVICE_LABEL[name] ?? name}: {hit.status}
            {hitFacts(hit) ? ` - ${hitFacts(hit)}` : ''}
          </div>
        ))
      ) : hitFacts(provider) ? (
        <div className="mut" style={{ fontSize: 12, paddingLeft: 10 }}>
          {hitFacts(provider)}
        </div>
      ) : null}
      {provider.tags && provider.tags.length > 0 && (
        <div className="mut" style={{ fontSize: 12, paddingLeft: 10 }}>
          tags: {provider.tags.join(', ')}
        </div>
      )}
    </div>
  );
}

function SourceCell({ m }: { m: ThreatIntelMatch }) {
  if (!m.details_recorded) {
    return (
      <>
        {m.source ?? 'M4'}
        <span className="sub">Provider answer not recorded for this alert (raised before 2026-12-04)</span>
      </>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
      {m.mock ? (
        <Tag tone="med">Mock data (M4 MOCK mode)</Tag>
      ) : (
        <Tag tone="info">{m.sources.join(', ') || m.source || 'M4'}</Tag>
      )}
      <span className="mut" style={{ fontSize: 12 }}>
        {m.verdict ?? '—'}
        {m.score != null ? ` · score ${m.score}` : ''}
        {m.enriched_at ? ` · ${new Date(m.enriched_at).toLocaleString()}` : ''}
      </span>
    </div>
  );
}

function MatchRow({ m }: { m: ThreatIntelMatch }) {
  const navigate = useNavigate();
  return (
    <tr>
      <td>
        <button type="button" className="btn mono" style={{ padding: '2px 8px' }} onClick={() => navigate(`/alerts/${m.alert_id}/response`)}>
          {m.alert_id.slice(0, 10)}
        </button>
        <span className="sub">
          {m.playbook_name ?? m.playbook_id}
          {m.created_at ? ` · ${new Date(m.created_at).toLocaleString()}` : ''}
        </span>
      </td>
      <td>
        <SeverityBadge riskTier={m.risk_tier as 'low' | 'medium' | 'high' | 'critical' | undefined} />
      </td>
      <td>
        {m.host}
        <span className="sub">
          {m.process_name ?? 'process'}
          {m.process_id != null ? ` (PID ${m.process_id})` : ''}
        </span>
      </td>
      <td className="mono" title={m.detection_id ?? undefined}>
        {m.detection_id ? short(m.detection_id, 12) : <span className="mut">none (TI-only alert)</span>}
      </td>
      <td>
        <span className="mono" title={m.indicator ?? undefined} style={{ wordBreak: 'break-all', fontSize: 12 }}>
          {m.indicator ?? '—'}
        </span>
        <span className="sub">{m.indicator_type ?? ''}</span>
      </td>
      <td>
        <SourceCell m={m} />
      </td>
      <td style={{ minWidth: 260 }}>
        {m.providers.length > 0 ? (
          m.providers.map((p, i) => <ProviderLines key={`${p.provider}-${i}`} provider={p} />)
        ) : (
          <span className="mut">No provider details recorded.</span>
        )}
        {m.links.length > 0 && (
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginTop: 4 }}>
            {m.links.map((l) => (
              <a key={l.url} href={l.url} target="_blank" rel="noopener noreferrer">
                {l.label} ↗
              </a>
            ))}
          </div>
        )}
      </td>
    </tr>
  );
}

function MatchesCard() {
  const { data, isLoading, isError } = useThreatIntelMatches({ limit: 100 });
  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }
  if (data.matches.length === 0) {
    return <StateMessage empty="No alert has carried a threat-intel match yet." />;
  }
  return (
    <div className="card">
      <h3 className="rule">
        Threat-intel matches on alerts
        <span>{data.total} total</span>
      </h3>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Alert</th>
              <th>Severity</th>
              <th>Host / process</th>
              <th>Detection ID</th>
              <th>Indicator (hash / IP / domain)</th>
              <th>Source</th>
              <th>What abuse.ch reports</th>
            </tr>
          </thead>
          <tbody>
            {data.matches.map((m) => (
              <MatchRow key={m.alert_id} m={m} />
            ))}
          </tbody>
        </table>
      </div>
      <div className="pad mut" style={{ fontSize: 13 }}>
        Lookups run in M4 on airdr-ml (abuse.ch MalwareBazaar, ThreatFox and URLhaus; OTX as context only). A match
        only counts as a signal when M4's verdict is <b>malicious</b>. The links open the public abuse.ch page for the
        indicator; they need no API key.
      </div>
    </div>
  );
}

function LegacyCacheCard() {
  const { data, isLoading, isError } = useThreatIntel({ limit: 100 });
  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }
  return (
    <div className="card">
      <h3 className="rule">
        Legacy lookup cache (VirusTotal / OpenSearch)
        <span>{data.total} total</span>
      </h3>
      {data.items.length === 0 ? (
        <div className="pad mut">Empty. The live pipeline no longer writes here; M4 keeps its own cache on airdr-ml.</div>
      ) : (
        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>Indicator</th>
                <th>Type</th>
                <th>Reputation</th>
                <th>Malware family</th>
                <th>Source</th>
                <th>Cached until</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={`${item.ioc_type}:${item.ioc_value}`}>
                  <td className="mono">{item.indicator ?? item.ioc_value ?? '—'}</td>
                  <td>{item.ioc_type ?? '—'}</td>
                  <td>
                    <ReputationBadge tier={item.reputation_tier} />
                  </td>
                  <td>{item.malware_family ?? '—'}</td>
                  <td>{item.source ?? '—'}</td>
                  <td className="mono">{item.cache_expiry ? new Date(item.cache_expiry).toLocaleString() : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function ThreatIntelligencePage() {
  return (
    <section className="screen">
      <PageHeader
        title="Threat Intelligence"
        sub="Indicator matches on alerts, from M4 (abuse.ch + OTX). Corroborates the ML; never the only reason to kill."
      />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
        <MatchesCard />
        <LegacyCacheCard />
      </div>
    </section>
  );
}
