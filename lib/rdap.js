const dns = require('dns');
const net = require('net');
dns.setDefaultResultOrder('ipv4first');
if (typeof net.setDefaultAutoSelectFamily === 'function') {
  net.setDefaultAutoSelectFamily(false);
}

// Cache IANA RDAP bootstrap map for 6 hours
let ianaBootstrapCache = { fetchedAt: 0, services: null };
const BOOTSTRAP_TTL_MS = 6 * 60 * 60 * 1000;

const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.lan', '.home', '.corp', '.arpa'];

/**
 * Validates and normalizes a domain name, rejecting IPs, ports, paths, and internal hosts (SSRF guard).
 * @param {string} rawInput
 * @returns {string} normalized lowercase FQDN
 */
function validateDomain(rawInput) {
  if (typeof rawInput !== 'string') {
    throw new Error('Domain must be a string.');
  }
  const trimmed = rawInput.trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed || trimmed.length > 253) {
    throw new Error('Invalid domain length.');
  }
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes(':') || trimmed.includes('?') || trimmed.includes('#')) {
    throw new Error('Enter a bare domain name (e.g. example.com) without protocol, port, or path.');
  }
  if (net.isIP(trimmed) !== 0) {
    throw new Error('IP addresses are not allowed. Enter a registered domain name.');
  }
  if (trimmed === 'localhost' || BLOCKED_SUFFIXES.some((s) => trimmed.endsWith(s))) {
    throw new Error('Internal or reserved hostnames are blocked.');
  }
  const labels = trimmed.split('.');
  if (labels.length < 2) {
    throw new Error('Domain must include a valid top-level domain (e.g. example.com).');
  }
  const labelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) {
      throw new Error(`Invalid domain label: "${label}".`);
    }
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) {
    throw new Error('Top-level domain cannot be purely numeric.');
  }
  return trimmed;
}

/**
 * Fetches and caches the IANA DNS RDAP bootstrap registry.
 */
async function getIanaBootstrap() {
  const now = Date.now();
  if (ianaBootstrapCache.services && now - ianaBootstrapCache.fetchedAt < BOOTSTRAP_TTL_MS) {
    return ianaBootstrapCache.services;
  }
  const res = await fetch('https://data.iana.org/rdap/dns.json', {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`IANA RDAP bootstrap returned HTTP ${res.status}`);
  }
  const json = await res.json();
  ianaBootstrapCache = { fetchedAt: now, services: json.services || [] };
  return ianaBootstrapCache.services;
}

const FAST_RDAP_SERVERS = {
  com: 'https://rdap.verisign.com/com/v1',
  net: 'https://rdap.verisign.com/net/v1',
  org: 'https://rdap.publicinterestregistry.org/rdap',
  xyz: 'https://rdap.centralnic.com/xyz',
  io: 'https://rdap.nic.io',
  dev: 'https://pubapi.registry.google/rdap',
  app: 'https://pubapi.registry.google/rdap',
  ai: 'https://rdap.nic.ai',
};

/**
 * Resolves the canonical, direct 200 OK authoritative RDAP URL for a domain.
 * Avoiding 302 redirects is critical for Primus proxytls reliability.
 * @param {string} domain
 * @returns {Promise<{ rdapUrl: string, registryBase: string, tld: string }>}
 */
async function resolveAuthoritativeRdapUrl(domain) {
  const normalized = validateDomain(domain);
  const tld = normalized.split('.').pop();

  if (FAST_RDAP_SERVERS[tld]) {
    const base = FAST_RDAP_SERVERS[tld];
    return {
      rdapUrl: `${base}/domain/${encodeURIComponent(normalized)}`,
      registryBase: base,
      tld,
    };
  }

  try {
    const services = await getIanaBootstrap();
    for (const [tlds, urls] of services) {
      if (Array.isArray(tlds) && tlds.includes(tld) && Array.isArray(urls) && urls.length > 0) {
        const httpsUrl = urls.find((u) => u.startsWith('https://')) || urls[0];
        const base = httpsUrl.replace(/\/+$/, '');
        return {
          rdapUrl: `${base}/domain/${encodeURIComponent(normalized)}`,
          registryBase: base,
          tld,
        };
      }
    }
  } catch {
    // Fallback to rdap.org redirect resolution if IANA bootstrap is unreachable
  }

  const probe = await fetch(`https://rdap.org/domain/${encodeURIComponent(normalized)}`, {
    method: 'HEAD',
    redirect: 'follow',
    signal: AbortSignal.timeout(15000),
  });
  if (!probe.url || !probe.url.startsWith('https://')) {
    throw new Error(`Could not resolve an HTTPS RDAP endpoint for .${tld}`);
  }
  const parsed = new URL(probe.url);
  return {
    rdapUrl: probe.url,
    registryBase: parsed.origin,
    tld,
  };
}

/**
 * Extracts registrar name and IANA ID from an RFC 9083 RDAP entities array.
 */
function extractRegistrar(entities) {
  if (!Array.isArray(entities)) return { name: 'Unknown / Redacted', ianaId: null };
  for (const entity of entities) {
    const roles = Array.isArray(entity.roles) ? entity.roles : [];
    if (!roles.includes('registrar')) continue;

    let ianaId = null;
    if (Array.isArray(entity.publicIds)) {
      const ianaEntry = entity.publicIds.find((p) =>
        String(p.type || '').toLowerCase().includes('iana')
      );
      if (ianaEntry && ianaEntry.identifier) {
        ianaId = String(ianaEntry.identifier);
      }
    }
    if (!ianaId && entity.handle) {
      ianaId = String(entity.handle);
    }

    let name = null;
    if (Array.isArray(entity.vcardArray) && Array.isArray(entity.vcardArray[1])) {
      const fnProp = entity.vcardArray[1].find(
        (item) => Array.isArray(item) && item[0] === 'fn' && typeof item[3] === 'string'
      );
      if (fnProp) {
        name = fnProp[3].trim();
      }
    }
    return {
      name: name || (ianaId ? `Registrar #${ianaId}` : 'Unknown / Redacted'),
      ianaId,
    };
  }
  return { name: 'Not listed in RDAP', ianaId: null };
}

/**
 * Parses an RFC 9083 RDAP domain JSON payload into normalized DomainSnapshot fields.
 */
function parseRdapResponse(rawJson, fallbackDomain) {
  if (!rawJson || typeof rawJson !== 'object') {
    throw new Error('Empty or invalid RDAP JSON payload.');
  }

  const domain = String(rawJson.ldhName || fallbackDomain || '').toLowerCase();
  const registrar = extractRegistrar(rawJson.entities);

  const events = Array.isArray(rawJson.events) ? rawJson.events : [];
  const findEvent = (actions) => {
    const ev = events.find((e) => actions.includes(String(e.eventAction || '').toLowerCase()));
    return ev && ev.eventDate ? String(ev.eventDate) : null;
  };

  const expiryDate = findEvent(['expiration', 'registrar expiration']);
  const registrationDate = findEvent(['registration']);
  const lastUpdated = findEvent(['last changed', 'last update of rdap database']);

  const nameservers = Array.isArray(rawJson.nameservers)
    ? rawJson.nameservers
        .map((ns) => String(ns.ldhName || '').toLowerCase().trim())
        .filter(Boolean)
        .sort()
    : [];

  const status = Array.isArray(rawJson.status)
    ? rawJson.status.map((s) => String(s))
    : [];

  const dnssecSigned = Boolean(rawJson.secureDNS && rawJson.secureDNS.delegationSigned);

  return {
    domain,
    registrar: registrar.name,
    registrarIanaId: registrar.ianaId,
    expiryDate,
    registrationDate,
    lastUpdated,
    nameservers,
    status,
    dnssecSigned,
  };
}

/**
 * Fetches live RDAP data directly from the authoritative registry.
 */
async function fetchLiveRdap(domain) {
  const normalized = validateDomain(domain);
  const { rdapUrl, registryBase, tld } = await resolveAuthoritativeRdapUrl(normalized);

  let res;
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      res = await fetch(rdapUrl, {
        headers: {
          Accept: 'application/rdap+json, application/json',
          'Accept-Encoding': 'identity',
        },
        signal: AbortSignal.timeout(20000),
      });
      break;
    } catch (e) {
      lastErr = e;
    }
  }
  if (!res) {
    throw lastErr || new Error(`Failed to reach RDAP server (${registryBase}).`);
  }

  if (res.status === 404) {
    throw new Error(`Domain "${normalized}" was not found in the .${tld} RDAP registry.`);
  }
  if (!res.ok) {
    throw new Error(`Authoritative RDAP server (${registryBase}) returned HTTP ${res.status}.`);
  }

  const rawJson = await res.json();
  const parsed = parseRdapResponse(rawJson, normalized);

  return {
    rdapUrl,
    registryBase,
    tld,
    parsed,
    rawJson,
  };
}

module.exports = {
  validateDomain,
  resolveAuthoritativeRdapUrl,
  parseRdapResponse,
  fetchLiveRdap,
};
