/**
 * dsh-proxy — runtime-switchable outbound proxy for DeepSeek Harness.
 *
 * The profile row's Config is marked volatile, so editing `mode`, `proxy`,
 * `noProxy`, `exportEnv`, or `bypassLoopback` re-applies routing in place
 * without remounting the plugin. Routing itself lives in lib/proxy-core.js.
 */

import z from '@deepseek-ai/schemastery'
import { DEFAULT_NO_KEEP_ALIVE_HOSTS, PROXY_MODES, createEngine, readSection } from './lib/proxy-core.js'

export { readSection }

/** Cordis plugin id; matches the Loader row id and the settings namespace. */
export const name = 'dsh-proxy'

/** No hard service dependencies; `settings` and `connection` are optional. */
export const inject = []

/** Read-only route snapshot served to the Web client. */
export const STATUS_PATH = '/api/dsh-proxy/status'

/**
 * Default allowlist for Direct mode: commonly used overseas developer, package
 * registry, AI and documentation hosts. Lives in the Config schema default so
 * a fresh install starts with it, while saving an edited (or emptied) list
 * persists the user's own choice without being overwritten.
 */
export const DEFAULT_PROXY_ONLY = [
  'github.com',
  'api.github.com',
  'codeload.github.com',
  'gist.github.com',
  'githubusercontent.com',
  'githubassets.com',
  'gitlab.com',
  'bitbucket.org',
  'npmjs.com',
  'registry.npmjs.org',
  'yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'crates.io',
  'static.crates.io',
  'proxy.golang.org',
  'sum.golang.org',
  'registry-1.docker.io',
  'auth.docker.io',
  'production.cloudflare.docker.com',
  'hub.docker.com',
  'openai.com',
  'api.openai.com',
  'anthropic.com',
  'api.anthropic.com',
  'claude.ai',
  'chatgpt.com',
  'huggingface.co',
  'cdn-lfs.huggingface.co',
  'googleapis.com',
  'gstatic.com',
  'vercel.com',
  'netlify.com',
  'supabase.com',
  'amazonaws.com',
  'azure.com',
  'digitalocean.com',
  'cloudflare.com',
  'stackoverflow.com',
  'stackexchange.com',
  'developer.mozilla.org',
  'wikipedia.org',
  'kubernetes.io',
  'docker.com',
]

/**
 * Explicit direct hosts for the `noProxy` ("直连地址") list — WorkBuddy's own
 * upstream, DeepSeek, and domestic services that should never be slowed down
 * by a proxy even when switching to Manual or Follow-system mode.
 */
export const DEFAULT_NO_PROXY = [
  'codebuddy.cn',
  'deepseek.com',
  'baidu.com',
  'bilibili.com',
  'gitee.com',
  'aliyun.com',
  'csdn.net',
  'qq.com',
  '163.com',
  'taobao.com',
  'jd.com',
  'douyin.com',
  'zhihu.com',
  'weibo.com',
  'sina.com.cn',
  'sohu.com',
  'xiaomi.com',
  'huawei.com',
  'tencent.com',
  'myqcloud.com',
  'feishu.cn',
  'dingtalk.com',
]

/**
 * Live schema of the `dsh-proxy` profile entry config. Every field is volatile
 * so a `cordis.patch.yml` edit or a settings write applies without a reload.
 */
export const Config = z.object({
  /** `direct` ignores proxies, `system` follows the OS/ambient proxy, `manual` uses `proxy`. */
  mode: z.union(PROXY_MODES).default('direct').volatile(),
  /** Manual proxy URL: http(s)://host:port or socks5://[user:pass@]host:port. */
  proxy: z.string().default('').volatile(),
  /** Hosts that bypass the proxy (curl-style: host, .suffix, host:port, *, <local>). */
  noProxy: z.array(String).default(DEFAULT_NO_PROXY).volatile(),
  /** In `direct` mode, only hosts matching these rules go through `proxy`. */
  proxyOnly: z.array(String).default(DEFAULT_PROXY_ONLY).volatile(),
  /** Hosts that never reuse a pooled socket (avoids upstream idle-socket RST). */
  noKeepAliveHosts: z.array(String).default(DEFAULT_NO_KEEP_ALIVE_HOSTS).volatile(),
  /** Also export HTTP(S)_PROXY/NO_PROXY so later child processes follow the route. */
  exportEnv: z.boolean().default(true).volatile(),
  /** Keep loopback traffic direct regardless of the bypass rules. */
  bypassLoopback: z.boolean().default(true).volatile(),
})

/**
 * Cordis entry.
 * @param ctx - Cordis context.
 * @param config - entry config resolved through {@link Config}.
 */
export function apply(ctx, config) {
  const engine = createEngine(ctx?.logger)
  const section = () => readSection(config)

  engine.apply(section())
  ctx.on('loader/volatile-update', () => engine.apply(section()))
  ctx.effect(() => () => engine.restore(), 'dsh-proxy: dispatcher lifetime')

  // The general settings row owns this section's UI, so no automatic page.
  ctx.inject(['settings'], (settingsCtx) => {
    settingsCtx.effect(
      () => settingsCtx.settings.configure({ auto: false }, settingsCtx.fiber),
      'dsh-proxy: settings page policy',
    )
  })

  // Read-only route snapshot for the settings row and the sidebar button.
  ctx.inject(['connection'], (connectionCtx) => {
    const dispose = connectionCtx.connection?.fetch?.register?.({
      path: STATUS_PATH,
      methods: ['GET'],
      requestBody: 'buffered',
      fetch: () => Response.json(
        engine.getStatus() ?? { ok: false, code: 'uninitialized' },
        { headers: { 'cache-control': 'no-store' } },
      ),
    })
    if (!dispose) return
    connectionCtx.effect(
      () => () => { void Promise.resolve(dispose()).catch(() => {}) },
      'dsh-proxy: status route',
    )
  })
}
