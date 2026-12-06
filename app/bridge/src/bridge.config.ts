// Host-aware multi-tenant bridge config.
//
// The SDK is jurisdiction-neutral — every tenant supplies its own brand
// block and API host at mount time. One build serves Lux, Hanzo, Zoo, and
// Pars without leaking another network's branding.
//
// Env resolution order (per key):
//   1. window.__ENV     — runtime, set by /__ENV.js at page load. One
//                         image, N envs. Serving container templates
//                         /__ENV.js from tenant / Host header at request time.
//   2. import.meta.env  — build-time Vite fallback, used in dev and as
//                         a safety net when /__ENV.js is empty.
//   3. Hostname preset  — derived from window.location.hostname so even a
//                         static SPA with an empty window.__ENV = {} cleanly
//                         renders Hanzo Bridge on bridge.hanzo.network and
//                         Lux Bridge on bridge.lux.network.
//   4. @luxfi/brand defaults — final fallback to the canonical Lux brand.

import type {
  BridgeConfig,
  BridgeMPCConfig,
  BridgeWalletConfig,
} from '@luxfi/bridge'
import luxBrandJson from '@luxfi/brand/brand.json'
import { getColorSVG } from '@luxfi/logo'

declare global {
  interface Window {
    __ENV?: Partial<Record<string, string>>
  }
}

const { shortName, primaryColor, supportEmail } = luxBrandJson.brand

const svgDataUrl = (svg: string): string =>
  `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`

const luxLogoDataUrl = svgDataUrl(getColorSVG())

const hanzoLogoDataUrl = svgDataUrl(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">' +
    '<rect width="512" height="512" rx="64" fill="#000"/>' +
    '<g transform="translate(64,64) scale(5.73)">' +
    '<path d="M22.21 67V44.64H0V67H22.21Z" fill="#fff"/>' +
    '<path d="M66.7 22.32H22.25L0.09 44.64H44.46L66.7 22.32Z" fill="#fff"/>' +
    '<path d="M22.21 0H0V22.32H22.21V0Z" fill="#fff"/>' +
    '<path d="M66.72 0H44.51V22.32H66.72V0Z" fill="#fff"/>' +
    '<path d="M66.72 67V44.64H44.51V67H66.72Z" fill="#fff"/>' +
    '</g></svg>',
)

const zooLogoDataUrl = svgDataUrl(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<circle cx="16" cy="16" r="16" fill="#2e7d32"/>' +
    '<text x="16" y="22" font-family="Arial Black, sans-serif" font-weight="900" font-size="16" fill="#fff" text-anchor="middle">Z</text>' +
    '</svg>',
)

const parsLogoDataUrl = svgDataUrl(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<circle cx="16" cy="16" r="16" fill="#18181b"/>' +
    '<text x="16" y="22" font-family="Arial Black, sans-serif" font-weight="900" font-size="16" fill="#fff" text-anchor="middle">P</text>' +
    '</svg>',
)

export interface HostBrandPreset {
  brandName: string
  description: string
  logoUrl: string
  faviconUrl: string
  primaryColor: string
  supportEmail: string
  docsUrl: string
  statusUrl: string
  iamOrg: string
  chainId: number
  nativeCurrency: string
  defaultSourceChainId: string
  walletDefaultChainId: number
}

/**
 * Resolve host-specific brand defaults from the browser hostname.
 * Guarantees that `bridge.hanzo.network` / `bridge.hanzo.ai` render Hanzo Bridge
 * (Chain 36963, native AI) even when `/__ENV.js` serves an empty `window.__ENV = {}`,
 * while `bridge.lux.network` stays Lux Bridge (Chain 96369, native LUX).
 */
export function resolveHostBrand(
  rawHostname: string | undefined,
  isTestnet: boolean,
): HostBrandPreset {
  const host = (rawHostname || '').trim().toLowerCase().replace(/\.$/, '')

  if (
    host === 'bridge.hanzo.network' ||
    host === 'bridge.hanzo.ai' ||
    host === 'bridge.hanzo-test.network' ||
    host === 'bridge.hanzo-dev.network' ||
    host.endsWith('.hanzo.network') ||
    host.endsWith('.hanzo.ai')
  ) {
    const testnet = isTestnet || host.includes('test') || host.includes('dev')
    const chainId = testnet ? 36962 : 36963
    return {
      brandName: 'Hanzo Bridge',
      description: 'Cross-chain bridge for the Hanzo Network.',
      logoUrl: hanzoLogoDataUrl,
      faviconUrl: hanzoLogoDataUrl,
      primaryColor: '#ffffff',
      supportEmail: 'support@hanzo.ai',
      docsUrl: 'https://docs.hanzo.ai',
      statusUrl: 'https://status.hanzo.ai',
      iamOrg: 'hanzo',
      chainId,
      nativeCurrency: 'AI',
      defaultSourceChainId: `evm:${chainId}`,
      walletDefaultChainId: chainId,
    }
  }

  if (
    host === 'bridge.zoo.network' ||
    host === 'bridge.zoo.ngo' ||
    host === 'bridge.zoo-test.network' ||
    host.endsWith('.zoo.network') ||
    host.endsWith('.zoo.ngo')
  ) {
    const testnet = isTestnet || host.includes('test')
    const chainId = testnet ? 200201 : 200200
    return {
      brandName: 'Zoo Bridge',
      description: 'Cross-chain bridge for the Zoo Network.',
      logoUrl: zooLogoDataUrl,
      faviconUrl: zooLogoDataUrl,
      primaryColor: '#2e7d32',
      supportEmail: 'support@zoo.ngo',
      docsUrl: 'https://docs.zoo.ngo',
      statusUrl: 'https://status.zoo.ngo',
      iamOrg: 'zoo',
      chainId,
      nativeCurrency: 'ZOO',
      defaultSourceChainId: `evm:${chainId}`,
      walletDefaultChainId: chainId,
    }
  }

  if (
    host === 'bridge.pars.network' ||
    host === 'bridge.pars-test.network' ||
    host.endsWith('.pars.network')
  ) {
    const testnet = isTestnet || host.includes('test')
    const chainId = testnet ? 494948 : 494949
    return {
      brandName: 'Pars Bridge',
      description: 'Cross-chain bridge for the Pars Network.',
      logoUrl: parsLogoDataUrl,
      faviconUrl: parsLogoDataUrl,
      primaryColor: '#ffffff',
      supportEmail: 'support@pars.network',
      docsUrl: 'https://docs.pars.network',
      statusUrl: 'https://status.pars.network',
      iamOrg: 'pars',
      chainId,
      nativeCurrency: 'PARS',
      defaultSourceChainId: `evm:${chainId}`,
      walletDefaultChainId: chainId,
    }
  }

  const testnet = isTestnet || host.includes('test')
  const chainId = testnet ? 96368 : 96369
  const luxName = `${shortName ?? 'Lux'} Bridge`
  return {
    brandName: luxName,
    description: `Cross-chain bridge for the ${shortName ?? 'Lux'} Network.`,
    logoUrl: luxLogoDataUrl,
    faviconUrl: luxLogoDataUrl,
    primaryColor: primaryColor || '#000000',
    supportEmail: supportEmail || 'support@lux.network',
    docsUrl: 'https://docs.lux.network/bridge',
    statusUrl: 'https://status.lux.network',
    iamOrg: 'lux',
    chainId,
    nativeCurrency: 'LUX',
    defaultSourceChainId: `lux:${chainId}`,
    walletDefaultChainId: testnet ? 11155111 : 1,
  }
}

const ALLOWED_MPC_PROTOCOLS: readonly NonNullable<BridgeMPCConfig['protocol']>[] = [
  'cggmp21',
  'frost',
  'bls',
  'doerner',
  'pulsar',
  'corona',
  'magnetar',
]

const parseChainIds = (raw: string | undefined): number[] | undefined => {
  if (!raw) return undefined
  const ids = raw
    .split(',')
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n))
  return ids.length > 0 ? ids : undefined
}

const parseChainId = (raw: string | undefined): number | undefined => {
  if (!raw) return undefined
  const n = Number.parseInt(raw, 10)
  return Number.isFinite(n) ? n : undefined
}

const parseMpcProtocol = (
  raw: string | undefined,
): NonNullable<BridgeMPCConfig['protocol']> => {
  if (!raw) return 'cggmp21'
  const match = ALLOWED_MPC_PROTOCOLS.find((p) => p === raw)
  return match ?? 'cggmp21'
}

export function resolveBridgeConfig(
  runtime: Partial<Record<string, string>>,
  hostname: string | undefined,
  build: Record<string, string | boolean | undefined>,
  origin = '',
): BridgeConfig {
  const env = (key: string, fallback?: string): string | undefined => {
    const r = runtime[key]
    if (r) return r
    const b = build[`VITE_${key}`]
    if (typeof b === 'string' && b) return b
    return fallback
  }

  const envSlug = env('BRIDGE_ENV', 'mainnet') ?? 'mainnet'
  const isTestnetEnv = envSlug === 'testnet' || envSlug === 'devnet'
  const preset = resolveHostBrand(hostname, isTestnetEnv)

  const brandName = env('BRIDGE_BRAND_NAME') || preset.brandName
  const networkName =
    brandName.replace(/\s*bridge\s*$/i, '').trim() || preset.brandName
  const brandDescription =
    env('BRIDGE_DESCRIPTION') ||
    (env('BRIDGE_BRAND_NAME')
      ? `Cross-chain bridge for the ${networkName} Network.`
      : preset.description)

  const fallbackSupportedChainIds = isTestnetEnv
    ? [36962, 96368, 200201, 11155111, 84532, 421614, 11155420, 17000]
    : [36963, 96369, 200200, 1, 42161, 8453, 137, 10]

  const wallet: BridgeWalletConfig = {
    walletConnectProjectId: env('WC_PROJECT_ID'),
    defaultChainId:
      parseChainId(env('BRIDGE_WALLET_DEFAULT_CHAIN')) ??
      preset.walletDefaultChainId,
    supportedChainIds:
      parseChainIds(env('BRIDGE_WALLET_SUPPORTED_CHAINS')) ??
      fallbackSupportedChainIds,
  }

  const mpc: BridgeMPCConfig = {
    publicUrl: env('BRIDGE_MPC_PUBLIC_URL', 'https://mpc.lux.network'),
    privateUrl: env('BRIDGE_MPC_PRIVATE_URL'),
    protocol: parseMpcProtocol(env('BRIDGE_MPC_PROTOCOL')),
  }

  const devApiHost = Boolean(build.DEV) && origin ? origin : undefined

  return {
    apiHost: devApiHost ?? env('BRIDGE_API_HOST', origin) ?? '',
    env: envSlug,
    clientId: env('BRIDGE_CLIENT_ID'),
    iamOrg: env('BRIDGE_IAM_ORG', preset.iamOrg),
    brand: {
      name: brandName,
      description: brandDescription,
      logoUrl: env('BRIDGE_LOGO_URL') || preset.logoUrl,
      faviconUrl: env('BRIDGE_FAVICON_URL') || preset.faviconUrl,
      primaryColor: env('BRIDGE_PRIMARY_COLOR') || preset.primaryColor,
      supportEmail: env('BRIDGE_SUPPORT_EMAIL') || preset.supportEmail,
      docsUrl: env('BRIDGE_DOCS_URL') || preset.docsUrl,
      statusUrl: env('BRIDGE_STATUS_URL') || preset.statusUrl,
      chainId: parseChainId(env('BRIDGE_CHAIN_ID')) ?? preset.chainId,
      nativeCurrency: env('BRIDGE_NATIVE_CURRENCY') || preset.nativeCurrency,
      defaultSourceChainId:
        env('BRIDGE_DEFAULT_SOURCE_CHAIN') || preset.defaultSourceChainId,
    },
    wallet,
    mpc,
  }
}

const runtime: Partial<Record<string, string>> =
  (typeof window !== 'undefined' && window.__ENV) || {}
const hostname =
  typeof window !== 'undefined' ? window.location.hostname : undefined
const origin = typeof window !== 'undefined' ? window.location.origin : ''

export const bridgeConfig: BridgeConfig = resolveBridgeConfig(
  runtime,
  hostname,
  import.meta.env as Record<string, string | boolean | undefined>,
  origin,
)
