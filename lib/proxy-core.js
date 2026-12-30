/**
 * dsh-proxy routing engine.
 *
 * Pure Node/undici logic with no DSH imports, so it can be exercised by the
 * local test harness. The Cordis entry in `index.js` owns the plugin lifetime,
 * the Config schema, and the status route; everything here decides which
 * dispatcher the process uses and which proxy environment children inherit.
 *
 * Mechanics: DSH, pi-ai, and the web tooling issue outbound requests through
 * `globalThis.fetch`, which reads undici's well-known global dispatcher slot
 * (`Symbol.for('undici.globalDispatcher.1')`). Installing a dispatcher there
 * reroutes every in-process request without restarting the Harness.
 */

import { execFileSync } from 'node:child_process'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect as connectTcp } from 'node:net'
import {
  Agent,
  Dispatcher,
  EnvHttpProxyAgent,
  Socks5ProxyAgent,
  getGlobalDispatcher,
  setGlobalDispatcher,
} from 'undici'

/** Routing modes the section accepts. */
export const PROXY_MODES = ['direct', 'system', 'manual']

/** Loopback hosts that stay direct unless `bypassLoopback` is turned off. */
export const LOOPBACK_NO_PROXY = ['localhost', '127.0.0.1', '::1']

/** Env keys that carry the proxy URL (exported to child processes). */
export const PROXY_ONLY_ENV_KEYS = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']
/** Env keys that carry the bypass list. */
export const NO_PROXY_ENV_KEYS = ['NO_PROXY', 'no_proxy']
/** Every env key this plugin may read or write (snapshot and restore surface). */
export const PROXY_ENV_KEYS = [...PROXY_ONLY_ENV_KEYS, ...NO_PROXY_ENV_KEYS]

/** Grace period before force-destroying a retired dispatcher's sockets. */
const RETIRE_DESTROY_MS = 30_000

/**
 * Hosts whose requests must never reuse a pooled socket.
 *
 * WorkBuddy's gateway occasionally closes idle keep-alive connections without
 * telling undici; the next streaming POST then hits `ECONNRESET` /
 * `UND_ERR_SOCKET` on a socket the upstream had already dropped. Short probes
 * pass because they open fresh connections, so the failure looks random and
 * account-independent. Disabling keep-alive ONLY for these hosts avoids stale
 * sockets without paying a fresh TCP+TLS handshake for every other origin.
 */
export const DEFAULT_NO_KEEP_ALIVE_HOSTS = ['codebuddy.cn']

/**
 * Resolve a Config instance or a plain config object into the section the
 * engine consumes. Volatile fields arrive as live references with `get()`.
 * @param config - entry config.
 * @returns `{ mode, proxy, noProxy, exportEnv, bypassLoopback }`.
 */
export function readSection(config) {
  const read = (field, fallback) => {
    const raw = config?.[field]
    const value = raw && typeof raw.get === 'function' ? raw.get() : raw
    return value === undefined ? fallback : value
  }
  const mode = read('mode', 'direct')
  const noProxy = read('noProxy', [])
  const proxyOnly = read('proxyOnly', [])
  const noKeepAliveHosts = read('noKeepAliveHosts', DEFAULT_NO_KEEP_ALIVE_HOSTS)
  return {
    mode: PROXY_MODES.includes(mode) ? mode : 'direct',
    proxy: String(read('proxy', '') ?? ''),
    noProxy: Array.isArray(noProxy) ? noProxy.map(String) : [],
    proxyOnly: Array.isArray(proxyOnly) ? proxyOnly.map(String) : [],
    noKeepAliveHosts: Array.isArray(noKeepAliveHosts) ? noKeepAliveHosts.map(String) : [],
    exportEnv: read('exportEnv', true) !== false,
    bypassLoopback: read('bypassLoopback', true) !== false,
  }
}

/** Canonical proxy protocol -> dispatcher factory. */
const PROXY_AGENT_FACTORIES = {
  // `noProxy` is frozen to '': EnvHttpProxyAgent re-reads the live NO_PROXY env
  // on every dispatch and would silently re-apply an operator or exported
  // bypass list on the HTTP leg only, diverging from the SOCKS leg.
  // RoutingDispatcher owns every bypass decision instead.
  http: (url, options) => new EnvHttpProxyAgent({ httpProxy: url, httpsProxy: url, noProxy: '', ...options }),
  https: (url, options) => new EnvHttpProxyAgent({ httpProxy: url, httpsProxy: url, noProxy: '', ...options }),
  socks5: (url, options) => new Socks5ProxyAgent(url, options),
}

/** URL scheme aliases folded onto a canonical protocol. */
const PROTOCOL_ALIASES = { socks5h: 'socks5', socks: 'socks5' }

/**
 * Normalize a proxy URL for undici: fold aliases onto canonical protocols.
 * @param raw - configured proxy URL.
 * @returns `{ url, protocol }` with a canonical scheme.
 * @throws when the URL is unparseable or its protocol unsupported.
 */
export function normalizeProxyUrl(raw) {
  const text = String(raw ?? '').trim()
  if (!text) throw new Error('proxy URL is empty')
  const url = new URL(text)
  const rawProtocol = url.protocol.replace(/:$/, '').toLowerCase()
  const protocol = PROTOCOL_ALIASES[rawProtocol] ?? rawProtocol
  if (!Object.hasOwn(PROXY_AGENT_FACTORIES, protocol)) {
    throw new Error(`unsupported proxy protocol "${protocol}" (use http, https, socks5, socks5h)`)
  }
  url.protocol = `${protocol}:`
  return { url: url.href, protocol }
}

/**
 * Mask userinfo in a proxy URL before logging or returning it.
 * @param proxyUrl - proxy URL.
 * @returns `scheme://host[:port]` with credentials replaced by `***`.
 */
export function redactProxyUrl(proxyUrl) {
  try {
    const url = new URL(String(proxyUrl))
    const userinfo = url.username || url.password ? '***@' : ''
    return `${url.protocol}//${userinfo}${url.host}`
  } catch {
    return '<invalid url>'
  }
}

/**
 * Whether `hostname` is a loopback literal: `localhost`, any 127.0.0.0/8
 * address, `::1`, or the this-host address 0.0.0.0.
 * @param hostname - request host (FQDN or IP literal, brackets tolerated).
 * @returns true when the host is loopback.
 */
export function isLoopbackHostname(hostname) {
  let host = String(hostname ?? '').toLowerCase().replace(/^\[(.+)\]$/, '$1')
  if (!host) return false
  if (host.endsWith('.') && !host.endsWith('..')) host = host.slice(0, -1)
  if (host === 'localhost' || host === '::1' || host === '0.0.0.0') return true
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
}

/**
 * Merge user bypass rules with the loopback set, deduplicating trimmed values
 * and preserving user spelling and order.
 * @param rules - user `noProxy` entries.
 * @returns user rules first, default loopback entries appended.
 */
export function mergeLoopbackNoProxy(rules) {
  const seen = new Set()
  const merged = []
  for (const value of [...(rules ?? []), ...LOOPBACK_NO_PROXY]) {
    const key = String(value ?? '').trim()
    if (!key || seen.has(key)) continue
    seen.add(key)
    merged.push(key)
  }
  return merged
}

/**
 * Split a curl-style `no_proxy` value into rules.
 * @param value - raw `NO_PROXY`/`no_proxy` string.
 * @returns trimmed, non-empty rules.
 */
export function parseNoProxyList(value) {
  if (!value) return []
  return String(value).split(',').map((entry) => entry.trim()).filter(Boolean)
}

/**
 * Whether a request to `hostname`:`port` matches a bypass rule list.
 *
 * Accepted forms: `*` (everything), `<local>` (hosts without a dot), a bare
 * host or `.suffix` (the host and its dot-boundary subdomains), `host:port`
 * pinning a port, and a single `*` wildcard at either end (`127.*`, `*.corp`).
 * @param hostname - request host (lowercase FQDN or IP literal).
 * @param port - effective request port as string, or null when unknown.
 * @param rules - raw bypass rules.
 * @returns true when the request must bypass the proxy.
 */
export function matchesNoProxy(hostname, port, rules) {
  if (!hostname || !rules?.length) return false
  const host = String(hostname).toLowerCase().replace(/^\[(.+)\]$/, '$1')
  const portNumber = port == null ? null : Number(port)
  for (const rawRule of rules) {
    const rule = String(rawRule ?? '').trim().toLowerCase()
    if (!rule) continue
    if (rule === '*') return true
    if (rule === '<local>') {
      if (!host.includes('.')) return true
      continue
    }
    let candidate = rule
    let rulePort = null
    const colon = rule.lastIndexOf(':')
    // A single colon means host:port; several mean an IPv6 literal.
    if (colon !== -1 && rule.indexOf(':') === colon) {
      candidate = rule.slice(0, colon)
      rulePort = rule.slice(colon + 1)
    }
    if (candidate.startsWith('[') && candidate.endsWith(']')) candidate = candidate.slice(1, -1)
    if (candidate.startsWith('*.')) candidate = candidate.slice(2)
    if (candidate.startsWith('.')) candidate = candidate.slice(1)
    if (candidate.endsWith('.')) candidate = candidate.slice(0, -1)
    if (!candidate) continue
    if (rulePort !== null && rulePort !== '*' && Number(rulePort) !== portNumber) continue
    if (candidate.startsWith('*')) {
      if (host.endsWith(candidate.slice(1))) return true
      continue
    }
    if (candidate.endsWith('*')) {
      if (host.startsWith(candidate.slice(0, -1))) return true
      continue
    }
    if (host === candidate || host.endsWith(`.${candidate}`)) return true
  }
  return false
}

/**
 * Split a request origin into hostname and effective port.
 * @param origin - request origin string or URL.
 * @returns `{ hostname, port }`, or null when the origin is unusable.
 */
export function originParts(origin) {
  try {
    const url = typeof origin === 'string' ? new URL(origin) : origin
    if (!url?.hostname) return null
    return {
      hostname: url.hostname.replace(/^\[(.+)\]$/, '$1').toLowerCase(),
      port: url.port || (url.protocol === 'https:' ? '443' : '80'),
    }
  } catch {
    return null
  }
}

/**
 * Dispatcher that sends matching origins direct and everything else through a
 * proxy dispatcher, so HTTP and SOCKS share one bypass implementation.
 */
class RoutingDispatcher extends Dispatcher {
  /** Marker so diagnostics can recognize dsh-proxy dispatchers. */
  static kind = 'dsh-proxy'

  #direct
  #proxied
  #freshDirect
  #freshProxied
  #noKeepAliveRules
  #rules
  #bypassLoopback
  #invert

  constructor(direct, proxied, rules, bypassLoopback, invert = false, noKeepAliveRules = [], freshProxied = proxied) {
    super()
    this.#direct = direct
    this.#proxied = proxied
    // undici's supported "no keep-alive" spelling is `pipelining: 0`
    // (passing `keepAlive: false` throws UND_ERR_INVALID_ARG on first dispatch).
    this.#freshDirect = new Agent({ pipelining: 0 })
    this.#freshProxied = freshProxied
    this.#noKeepAliveRules = noKeepAliveRules ?? []
    this.#rules = rules
    this.#bypassLoopback = bypassLoopback ?? false
    this.#invert = invert
  }

  dispatch(options, handler) {
    const parts = originParts(options?.origin)
    const loopback = parts !== null
      && this.#bypassLoopback
      && isLoopbackHostname(parts.hostname)
    const matched = parts !== null
      && matchesNoProxy(parts.hostname, parts.port, this.#rules)
    // Normal mode: matched rules bypass the proxy. Invert mode ("direct +
    // proxyOnly"): ONLY matched rules go through the proxy; loopback is always
    // direct in both modes.
    const bypass = loopback || (this.#invert ? !matched : matched)
    // Hosts with intermittent upstream socket resets bypass the connection
    // pool, on whichever leg (direct or proxied) serves them.
    const fresh = parts !== null
      && matchesNoProxy(parts.hostname, parts.port, this.#noKeepAliveRules)
    const dispatcher = bypass
      ? (fresh ? this.#freshDirect : this.#direct)
      : (fresh ? this.#freshProxied : this.#proxied)
    return dispatcher.dispatch(options, handler)
  }

  /** Fan a lifecycle call out to both inner dispatchers. */
  #fan(method) {
    const targets = new Set([this.#direct, this.#proxied, this.#freshDirect, this.#freshProxied])
    return Promise.allSettled([...targets].map(target => target[method]())).then(() => {})
  }

  close() {
    return this.#fan('close')
  }

  destroy() {
    return this.#fan('destroy')
  }
}

/** Wrap `proxied` in the routing dispatcher when bypass or fresh-socket routing exists. */
function withBypass(proxied, rules, bypassLoopback, invert = false, noKeepAliveRules = [], freshProxied = proxied) {
  return rules?.length || bypassLoopback || noKeepAliveRules?.length
    ? new RoutingDispatcher(new Agent(), proxied, rules, bypassLoopback, invert, noKeepAliveRules, freshProxied)
    : proxied
}

/**
 * Build the dispatcher for a resolved manual section.
 * @param section - `{ proxy, noProxy, bypassLoopback }`.
 * @returns an undici Dispatcher installing the described routing.
 * @throws when the proxy URL is unparseable or its protocol unsupported.
 */
export function buildDispatcher(section) {
  const { url, protocol } = normalizeProxyUrl(section.proxy)
  return withBypass(
    PROXY_AGENT_FACTORIES[protocol](url),
    section.noProxy ?? [],
    section.bypassLoopback !== false,
    false,
    section.noKeepAliveHosts ?? [],
    PROXY_AGENT_FACTORIES[protocol](url, { pipelining: 0 }),
  )
}

/**
 * Build the inverted dispatcher for `direct` mode with a `proxyOnly` allowlist:
 * everything is direct EXCEPT hosts matching the allowlist, which go through
 * `section.proxy`. Loopback stays direct.
 * @param section - `{ proxy, proxyOnly, bypassLoopback }`.
 * @returns an undici Dispatcher installing the described routing.
 * @throws when the proxy URL is unparseable or its protocol unsupported.
 */
export function buildProxyOnlyDispatcher(section) {
  const { url, protocol } = normalizeProxyUrl(section.proxy)
  return withBypass(
    PROXY_AGENT_FACTORIES[protocol](url),
    section.proxyOnly ?? [],
    section.bypassLoopback !== false,
    true,
    section.noKeepAliveHosts ?? [],
    PROXY_AGENT_FACTORIES[protocol](url, { pipelining: 0 }),
  )
}

/**
 * Local loopback forwarder that gives CHILD PROCESSES the same allowlist
 * routing as in-process fetch.
 *
 * Curl's `NO_PROXY` can only list hosts to bypass; it cannot express "only
 * these hosts use the proxy". Exporting a local `HTTP_PROXY` pointing at this
 * server solves that: child processes (git, npm, curl, …) send CONNECT / HTTP
 * requests here, and this server forwards allowlisted targets to the real
 * upstream proxy while connecting everything else directly. Binds strictly to
 * 127.0.0.1 on an ephemeral port; no external clients can reach it.
 *
 * @param options - `{ proxy, rules, bypassLoopback, logger }`.
 * @returns `{ url, close() }` with the loopback proxy URL.
 */
export async function createAllowlistForwarder(options) {
  const upstream = normalizeProxyUrl(options.proxy)
  if (upstream.protocol !== 'http' && upstream.protocol !== 'https') {
    throw new Error('subprocess allowlist forwarding requires an HTTP(S) upstream proxy')
  }
  const upstreamRequest = upstream.protocol === 'https' ? httpsRequest : httpRequest
  const upstreamUrl = new URL(upstream.url)
  const upstreamHost = upstreamUrl.hostname
  const upstreamPort = Number(upstreamUrl.port || (upstream.protocol === 'https' ? 443 : 80))
  const upstreamAuth = upstreamUrl.username
    ? `Basic ${Buffer.from(
      `${decodeURIComponent(upstreamUrl.username)}:${decodeURIComponent(upstreamUrl.password)}`,
    ).toString('base64')}`
    : undefined
  const rules = options.rules ?? []
  const bypassLoopback = options.bypassLoopback !== false
  const shouldProxy = (hostname, port) => {
    if (bypassLoopback && isLoopbackHostname(hostname)) return false
    return matchesNoProxy(hostname, port, rules)
  }

  const server = createHttpServer()

  server.on('connect', (req, clientSocket, head) => {
    const parts = originParts(`http://${req.url ?? ''}`)
    if (parts === null) {
      clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
      return
    }
    const target = `${parts.hostname}:${parts.port}`
    if (!shouldProxy(parts.hostname, parts.port)) {
      const socket = connectTcp(Number(parts.port), parts.hostname, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head?.length) socket.write(head)
        socket.pipe(clientSocket)
        clientSocket.pipe(socket)
      })
      socket.on('error', (error) => {
        clientSocket.end(`HTTP/1.1 502 Bad Gateway\r\n\r\n${error.message}`)
      })
      clientSocket.on('error', () => socket.destroy())
      return
    }
    const upReq = upstreamRequest({
      hostname: upstreamHost,
      port: upstreamPort,
      method: 'CONNECT',
      path: target,
      headers: {
        Host: target,
        ...upstreamAuth === undefined ? {} : { 'Proxy-Authorization': upstreamAuth },
      },
    })
    upReq.on('connect', (res, upSocket, upHead) => {
      if (res.statusCode !== 200) {
        upSocket.destroy()
        clientSocket.end(`HTTP/1.1 ${res.statusCode ?? 502} ${res.statusMessage ?? ''}\r\n\r\n`)
        return
      }
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (upHead?.length) clientSocket.write(upHead)
      upSocket.pipe(clientSocket)
      clientSocket.pipe(upSocket)
      if (head?.length) upSocket.write(head)
    })
    upReq.on('error', (error) => {
      clientSocket.end(`HTTP/1.1 502 Bad Gateway\r\n\r\n${error.message}`)
    })
    clientSocket.on('error', () => upReq.destroy())
    upReq.end()
  })

  server.on('request', (req, res) => {
    let targetUrl
    try {
      targetUrl = new URL(req.url ?? '', 'http://localhost')
    } catch {
      res.writeHead(400)
      res.end()
      return
    }
    const hostname = targetUrl.hostname.toLowerCase().replace(/^\[(.+)\]$/, '$1')
    const port = targetUrl.port || (targetUrl.protocol === 'https:' ? '443' : '80')
    if (!hostname) {
      res.writeHead(400)
      res.end()
      return
    }
    const headers = { ...req.headers }
    delete headers['proxy-connection']
    const useProxy = shouldProxy(hostname, port)
    const outReq = useProxy
      ? upstreamRequest({
        hostname: upstreamHost,
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers: {
          ...headers,
          ...upstreamAuth === undefined ? {} : { 'Proxy-Authorization': upstreamAuth },
        },
      })
      : (targetUrl.protocol === 'https:' ? httpsRequest : httpRequest)({
        hostname,
        port: Number(port),
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers,
      })
    outReq.on('response', (upRes) => {
      res.writeHead(upRes.statusCode ?? 502, upRes.headers)
      upRes.pipe(res)
    })
    outReq.on('error', (error) => {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
      res.end(`allowlist forwarder: ${error.message}`)
    })
    req.pipe(outReq)
    res.on('close', () => outReq.destroy())
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  const address = server.address()
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve) => {
      server.close(() => resolve())
      server.closeAllConnections?.()
    }),
  }
}

/**
 * Build the dispatcher for `system` mode from a detected proxy spec.
 * HTTP(S) wins over SOCKS; both legs are pinned so the agent never re-reads
 * environment variables for a missing leg.
 * @param detected - normalized detection result.
 * @param bypassLoopback - honor the section's loopback bypass (default true).
 * @returns an undici Dispatcher following the detected system proxy.
 */
export function buildSystemDispatcher(detected, bypassLoopback = true) {
  const rules = detected?.noProxy ?? []
  if (detected?.httpProxy || detected?.httpsProxy) {
    const http = detected.httpProxy ?? detected.httpsProxy
    const https = detected.httpsProxy ?? detected.httpProxy
    return withBypass(
      new EnvHttpProxyAgent({ httpProxy: http, httpsProxy: https, noProxy: '' }),
      rules, bypassLoopback, false, DEFAULT_NO_KEEP_ALIVE_HOSTS,
      new EnvHttpProxyAgent({ httpProxy: http, httpsProxy: https, noProxy: '', pipelining: 0 }),
    )
  }
  if (detected?.socksProxy) {
    return withBypass(
      new Socks5ProxyAgent(detected.socksProxy),
      rules, bypassLoopback, false, DEFAULT_NO_KEEP_ALIVE_HOSTS,
      new Socks5ProxyAgent(detected.socksProxy, { pipelining: 0 }),
    )
  }
  return withBypass(new Agent(), [], bypassLoopback, false, DEFAULT_NO_KEEP_ALIVE_HOSTS)
}

/**
 * Parse `scutil --proxy` output (NeXTSTEP plist text) into a normalized spec.
 * Handles explicit HTTP/HTTPS/SOCKS proxies and the `ExceptionsList` bypass
 * list; PAC and auto-discovery are reported through the `pac` flag because a
 * PAC script cannot be executed here.
 * @param text - raw `scutil --proxy` stdout.
 * @returns normalized spec; `noProxy` is always an array.
 */
export function parseScutilProxy(text) {
  const source = String(text ?? '')
  const bool = (key) => new RegExp(`\\b${key}\\s*:\\s*1\\b`).test(source)
  const str = (key) => source.match(new RegExp(`\\b${key}\\s*:\\s*([^\\s\\n]+)`))?.[1]
  const list = (key) => {
    const at = source.indexOf(`${key} : <array>`)
    if (at === -1) return []
    const open = source.indexOf('{', at)
    const close = open === -1 ? -1 : source.indexOf('}', open)
    if (open === -1 || close === -1) return []
    return source
      .slice(open + 1, close)
      .split('\n')
      .map((line) => line.replace(/^\s*\d+\s*:\s*/, '').trim())
      .filter(Boolean)
  }

  const pac = bool('ProxyAutoConfigEnable') || bool('ProxyAutoDiscoveryEnable')
  const httpHost = bool('HTTPEnable') ? str('HTTPProxy') : undefined
  const httpsHost = bool('HTTPSEnable') ? str('HTTPSProxy') : undefined
  const socksHost = bool('SOCKSEnable') ? str('SOCKSProxy') : undefined
  // Read a port only for an enabled protocol, so a stale port never leaks in.
  const httpPort = httpHost ? str('HTTPPort') : undefined
  const httpsPort = httpsHost ? str('HTTPSPort') : undefined
  const socksPort = socksHost ? str('SOCKSPort') : undefined

  return {
    httpProxy: httpHost ? `http://${httpHost}:${httpPort}` : undefined,
    httpsProxy: httpsHost ? `http://${httpsHost}:${httpsPort}` : undefined,
    socksProxy: socksHost ? `socks5://${socksHost}:${socksPort}` : undefined,
    noProxy: list('ExceptionsList'),
    pac,
  }
}

/**
 * Parse `reg query "…\Internet Settings"` output from Windows into a
 * normalized spec. `ProxyServer` accepts one `host:port` or per-scheme
 * `http=…;https=…;socks=…` entries; `ProxyOverride` is the bypass list, where
 * `<local>` keeps dotless hostnames direct.
 * @param text - raw reg.exe stdout.
 * @returns normalized spec; `noProxy` is always an array.
 */
export function parseWindowsProxy(text) {
  const values = new Map()
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const match = /^\s{2,}(\S+)\s+(REG_[A-Z_]+)\s+(.*)$/.exec(line)
    if (match) values.set(match[1], match[3].trim())
  }

  const rawEnable = values.get('ProxyEnable')
  const enabled = rawEnable === '1' || /^0x0*1$/i.test(rawEnable ?? '')
  const noProxy = (values.get('ProxyOverride') ?? '')
    .split(';')
    .map((entry) => entry.trim())
    .filter(Boolean)
  const pac = Boolean((values.get('AutoConfigURL') ?? '').trim())
  if (!enabled) return { httpProxy: undefined, httpsProxy: undefined, socksProxy: undefined, noProxy, pac }

  const server = values.get('ProxyServer') ?? ''
  if (!server) return { httpProxy: undefined, httpsProxy: undefined, socksProxy: undefined, noProxy, pac }

  if (!server.includes('=')) {
    const url = `http://${server.replace(/^[a-z]+:\/\//i, '')}`
    return { httpProxy: url, httpsProxy: url, socksProxy: undefined, noProxy, pac }
  }

  let httpProxy
  let httpsProxy
  let socksProxy
  for (const entry of server.split(';')) {
    const [scheme, target] = entry.split('=')
    const key = String(scheme ?? '').trim().toLowerCase()
    const value = String(target ?? '').trim()
    if (!key || !value) continue
    if (key === 'socks' || key === 'socks5' || key === 'socks4') {
      socksProxy = `socks5://${value.replace(/^[a-z0-9]+:\/\//i, '')}`
    } else if (key === 'http') {
      httpProxy = `http://${value.replace(/^[a-z0-9]+:\/\//i, '')}`
    } else if (key === 'https') {
      httpsProxy = `http://${value.replace(/^[a-z0-9]+:\/\//i, '')}`
    }
  }
  return { httpProxy, httpsProxy, socksProxy, noProxy, pac }
}

/**
 * Read the Windows per-user proxy configuration from the registry.
 * @returns normalized spec from {@link parseWindowsProxy}.
 * @throws when reg.exe is unavailable or the key cannot be read.
 */
export function readWindowsProxy() {
  const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
  const output = execFileSync('reg', ['query', key], {
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  return parseWindowsProxy(output)
}

/**
 * Read the macOS system proxy configuration through `scutil --proxy`.
 * @returns normalized spec from {@link parseScutilProxy}.
 * @throws when scutil is unavailable.
 */
export function readMacosProxy() {
  const output = execFileSync('scutil', ['--proxy'], {
    encoding: 'utf8',
    timeout: 5000,
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  return parseScutilProxy(output)
}

/**
 * Build a normalized spec from proxy environment variables.
 * @param env - environment to read (defaults to process.env).
 * @returns spec or null when no usable variable is set.
 */
export function proxyFromEnv(env = process.env) {
  let httpProxy = env?.HTTP_PROXY || env?.http_proxy
  let httpsProxy = env?.HTTPS_PROXY || env?.https_proxy
  const noProxy = parseNoProxyList(env?.NO_PROXY ?? env?.no_proxy)
  let socksProxy

  // curl-style catch-all: honored only when the per-protocol vars are absent.
  const allProxy = env?.ALL_PROXY || env?.all_proxy
  if (allProxy && !httpProxy && !httpsProxy) {
    let scheme = ''
    try {
      scheme = new URL(allProxy).protocol.replace(/:$/, '').toLowerCase()
    } catch {
      scheme = ''
    }
    if (scheme === 'socks' || scheme === 'socks5' || scheme === 'socks5h') {
      socksProxy = normalizeProxyUrl(allProxy).url
    } else {
      httpProxy = allProxy
      httpsProxy = allProxy
    }
  }

  if (!httpProxy && !httpsProxy && !socksProxy) return null
  return { httpProxy, httpsProxy, socksProxy, noProxy, pac: false }
}

/**
 * Detect the proxy outbound traffic should follow: environment variables
 * first, then the platform store (Windows registry, macOS `scutil`).
 * @param options - `platform` and `env` overrides for tests.
 * @returns normalized spec with a `source`, or null when nothing is configured.
 */
export function detectSystemProxy(options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env

  try {
    const detected = proxyFromEnv(env)
    if (detected) return { ...detected, source: 'environment' }
  } catch {
    // A malformed ALL_PROXY is not a usable system proxy.
  }

  if (platform === 'win32') {
    try {
      const detected = readWindowsProxy()
      if (detected.httpProxy || detected.httpsProxy || detected.socksProxy || detected.pac) {
        return { ...detected, source: 'windows' }
      }
    } catch {
      // Unreadable registry: fall through to "no system proxy".
    }
  }

  if (platform === 'darwin') {
    try {
      const detected = readMacosProxy()
      if (detected.httpProxy || detected.httpsProxy || detected.socksProxy || detected.pac) {
        return { ...detected, source: 'macos' }
      }
    } catch {
      // scutil unavailable: fall through.
    }
  }

  return null
}

/**
 * Windows environment variables are case-insensitive, so the upper- and
 * lower-case spellings are one variable there. POSIX keeps them distinct, so
 * both spellings are written and cleared together.
 */
const IS_WINDOWS = process.platform === 'win32'

/** Logical proxy variables, independent of spelling. */
const PROXY_ENV_NAMES = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY']
/** Bypass-list variable. */
const NO_PROXY_ENV_NAME = 'NO_PROXY'

/** Read one logical variable whatever spelling the environment uses. */
function readEnv(name) {
  const wanted = name.toLowerCase()
  for (const key of Object.keys(process.env)) {
    if (key.toLowerCase() === wanted) return process.env[key]
  }
  return undefined
}

/** Remove every spelling of one logical variable. */
function clearEnv(name) {
  const wanted = name.toLowerCase()
  for (const key of Object.keys(process.env)) {
    if (key.toLowerCase() === wanted) delete process.env[key]
  }
}

/** Write one logical variable in every spelling its platform keeps apart. */
function writeEnv(name, value) {
  clearEnv(name)
  process.env[name] = value
  if (!IS_WINDOWS) process.env[name.toLowerCase()] = value
}

/**
 * Owns exported proxy environment variables: takes one snapshot before the
 * first write, adopts operator values that appear mid-session, and restores
 * everything on demand.
 * @returns `{ sync(spec), restore() }`, where `spec` is
 * `{ proxy, noProxy, bypassLoopback }` or null to restore.
 */
export function createEnvManager() {
  let snapshot = null
  let exported = {}

  function restore() {
    if (!snapshot) return
    for (const name of [...PROXY_ENV_NAMES, NO_PROXY_ENV_NAME]) {
      const prior = snapshot[name]
      if (prior === null) clearEnv(name)
      else writeEnv(name, prior)
    }
    snapshot = null
    exported = {}
  }

  /** Preserve a value the operator set mid-session instead of clobbering it. */
  function adoptOperatorValue(next, name) {
    const live = readEnv(name)
    if (next[name] === null && live !== undefined && live !== exported[name]) next[name] = live
  }

  /**
   * Export the proxy route, or restore the pre-plugin environment.
   * @param spec - `{ proxy, noProxy, bypassLoopback }`, or null to restore.
   */
  function sync(spec) {
    if (!spec?.proxy) {
      restore()
      return
    }
    const force = spec.force === true
    const next = snapshot ?? {
      ...Object.fromEntries(PROXY_ENV_NAMES.map((name) => [name, readEnv(name) ?? null])),
      [NO_PROXY_ENV_NAME]: readEnv(NO_PROXY_ENV_NAME) ?? null,
    }
    const noProxy = spec.bypassLoopback === false
      ? (spec.noProxy?.length ? spec.noProxy.join(',') : undefined)
      : mergeLoopbackNoProxy(spec.noProxy).join(',')

    for (const name of PROXY_ENV_NAMES) {
      if (!force) adoptOperatorValue(next, name)
      if (!force && next[name] !== null) continue
      writeEnv(name, spec.proxy)
      exported[name] = spec.proxy
    }

    if (!force) adoptOperatorValue(next, NO_PROXY_ENV_NAME)
    if (force || next[NO_PROXY_ENV_NAME] === null) {
      if (noProxy) {
        writeEnv(NO_PROXY_ENV_NAME, noProxy)
        exported[NO_PROXY_ENV_NAME] = noProxy
      } else {
        clearEnv(NO_PROXY_ENV_NAME)
        delete exported[NO_PROXY_ENV_NAME]
      }
    }
    snapshot = next
  }

  return { sync, restore }
}

/** Gracefully retire a replaced dispatcher, then force-close leftovers. */
function retire(dispatcher) {
  Promise.resolve(dispatcher.close?.()).catch(() => {})
  const timer = setTimeout(() => {
    Promise.resolve(dispatcher.destroy?.()).catch(() => {})
  }, RETIRE_DESTROY_MS)
  timer.unref?.()
}

/**
 * Create the switch engine: applies resolved sections to the global dispatcher
 * and the exported environment, restoring the pre-plugin state on dispose.
 * @param logger - Cordis logger, or null in tests.
 * @returns `{ apply(section), restore(), getStatus() }`.
 */
export function createEngine(logger) {
  let baseline
  let installed = null
  let forwarder = null
  const env = createEnvManager()
  let generation = 0
  let status = null

  function log(level, message) {
    logger?.[level]?.(message)
  }

  function publish(effective, code, detected) {
    const manual = effective.mode === 'manual'
    const allowlist = effective.mode === 'direct'
      && effective.proxyOnly.length > 0
      && code === 'applied'
    const routed = code === 'applied'
    const http = manual || allowlist
      ? effective.proxy
      : detected?.httpProxy ?? detected?.httpsProxy ?? detected?.socksProxy
    const https = manual || allowlist
      ? effective.proxy
      : detected?.httpsProxy ?? detected?.httpProxy ?? detected?.socksProxy
    const socks = manual || allowlist
      ? routed && normalizeProxyUrl(effective.proxy).protocol === 'socks5'
      : !detected?.httpProxy && !detected?.httpsProxy
    status = Object.freeze({
      ok: true,
      mode: effective.mode,
      code,
      route: routed ? (allowlist ? 'allowlist' : socks ? 'socks5' : 'http(s)') : 'direct',
      source: manual || allowlist ? 'manual' : routed ? detected?.source ?? 'none' : 'none',
      httpEndpoint: routed && http ? redactProxyUrl(http) : null,
      httpsEndpoint: routed && https ? redactProxyUrl(https) : null,
      noProxyCount: (allowlist ? effective.proxyOnly : manual ? effective.noProxy : detected?.noProxy ?? []).length,
      noKeepAliveCount: effective.noKeepAliveHosts.length,
      bypassLoopback: effective.bypassLoopback,
      // Curl-style NO_PROXY cannot express "only these hosts use the proxy",
      // so allowlist mode exports the local forwarder's URL instead.
      exportedEnv: Boolean(effective.exportEnv && routed && (manual || detected || allowlist)),
      pac: Boolean(detected?.pac),
      generation: ++generation,
      appliedAt: new Date().toISOString(),
    })
  }

  function teardown() {
    if (forwarder) {
      const retired = forwarder
      forwarder = null
      Promise.resolve(retired.close()).catch(() => {})
    }
    if (installed) {
      const retired = installed
      installed = null
      setGlobalDispatcher(baseline)
      retire(retired)
    }
    env.restore()
  }

  function apply(section) {
    const effective = {
      mode: PROXY_MODES.includes(section?.mode) ? section.mode : 'direct',
      proxy: String(section?.proxy ?? '').trim(),
      noProxy: (section?.noProxy ?? []).map(String),
      proxyOnly: (section?.proxyOnly ?? []).map(String),
      noKeepAliveHosts: (section?.noKeepAliveHosts ?? DEFAULT_NO_KEEP_ALIVE_HOSTS).map(String),
      exportEnv: section?.exportEnv !== false,
      bypassLoopback: section?.bypassLoopback !== false,
    }
    if (baseline === undefined) baseline = getGlobalDispatcher()
    teardown()

    if (effective.mode === 'direct') {
      env.restore()
      if (effective.proxyOnly.length > 0) {
        if (!effective.proxy) {
          publish(effective, 'direct-allowlist-missing')
          log('error', 'dsh-proxy: allowlist set but no proxy URL — staying direct')
          return
        }
        let dispatcher
        try {
          dispatcher = buildProxyOnlyDispatcher(effective)
        } catch (error) {
          publish(effective, 'direct-allowlist-error')
          log('error', `dsh-proxy: invalid allowlist proxy, staying direct — ${error.message}`)
          return
        }
        installed = dispatcher
        setGlobalDispatcher(dispatcher)
        publish(effective, 'applied')
        log('info', `dsh-proxy: direct with ${effective.proxyOnly.length} allowlist rule(s) via ${redactProxyUrl(effective.proxy)}`)
        if (effective.exportEnv) {
          const currentGeneration = generation
          void createAllowlistForwarder({
            proxy: effective.proxy,
            rules: effective.proxyOnly,
            bypassLoopback: effective.bypassLoopback,
            logger,
          }).then((started) => {
            // A newer apply() or restore() superseded this forwarder.
            if (currentGeneration !== generation || installed !== dispatcher) {
              void started.close().catch(() => {})
              return
            }
            forwarder = started
            env.sync({ proxy: started.url, noProxy: [], bypassLoopback: effective.bypassLoopback, force: true })
            log('info', `dsh-proxy: subprocess allowlist proxy at ${started.url}`)
          }).catch((error) => {
            log('warn', `dsh-proxy: subprocess allowlist forwarding unavailable (${error.message}); in-process routing still active`)
          })
        } else {
          env.restore()
        }
        return
      }
      publish(effective, 'direct')
      log('info', 'dsh-proxy: direct')
      return
    }

    if (effective.mode === 'system') {
      // Never let our own earlier export pollute the system-proxy read.
      env.restore()
      let detected
      try {
        detected = detectSystemProxy()
      } catch (error) {
        publish(effective, 'system-detection-error')
        log('error', `dsh-proxy: cannot read the system proxy, staying direct — ${error.message}`)
        return
      }
      if (!detected || (!detected.httpProxy && !detected.httpsProxy && !detected.socksProxy)) {
        publish(effective, detected?.pac ? 'system-pac-only' : 'system-unavailable', detected)
        log('info', detected?.pac
          ? 'dsh-proxy: the system proxy is a PAC script, which cannot be followed — staying direct'
          : 'dsh-proxy: no usable system proxy — staying direct')
        return
      }
      let dispatcher
      try {
        dispatcher = buildSystemDispatcher(detected, effective.bypassLoopback)
      } catch (error) {
        publish(effective, 'system-apply-error', detected)
        log('error', `dsh-proxy: cannot follow the system proxy, staying direct — ${error.message}`)
        return
      }
      installed = dispatcher
      setGlobalDispatcher(dispatcher)
      if (effective.exportEnv) {
        env.sync({
          proxy: detected.httpProxy ?? detected.httpsProxy ?? detected.socksProxy,
          noProxy: detected.noProxy,
          bypassLoopback: effective.bypassLoopback,
        })
      }
      publish(effective, 'applied', detected)
      log('info', `dsh-proxy: following the ${detected.source} proxy (${describe(detected)})`)
      return
    }

    if (!effective.proxy) {
      env.restore()
      publish(effective, 'manual-missing')
      log('error', 'dsh-proxy: manual mode without a proxy URL — staying direct')
      return
    }

    let dispatcher
    try {
      dispatcher = buildDispatcher(effective)
    } catch (error) {
      env.restore()
      publish(effective, 'manual-apply-error')
      log('error', `dsh-proxy: invalid configuration, staying direct — ${error.message}`)
      return
    }
    installed = dispatcher
    setGlobalDispatcher(dispatcher)
    if (effective.exportEnv) env.sync(effective)
    else env.restore()
    publish(effective, 'applied')
    const rules = effective.noProxy.length ? `, noProxy ${effective.noProxy.length} rule(s)` : ''
    log('info', `dsh-proxy: routing global fetch via ${redactProxyUrl(effective.proxy)}${rules}`)
  }

  function restore() {
    teardown()
    env.restore()
  }

  return {
    apply,
    restore,
    getStatus: () => (status ? { ...status } : null),
  }
}

/** Human-readable summary of a detected proxy for the switch log. */
function describe(detected) {
  const url = detected?.httpProxy ?? detected?.httpsProxy ?? detected?.socksProxy
  const parts = [url ? redactProxyUrl(url) : 'direct']
  if (detected?.noProxy?.length) parts.push(`noProxy ${detected.noProxy.length} rule(s)`)
  return parts.join(', ')
}
