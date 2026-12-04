// bridge.lux.network — slim tenant entry.
//
// Everything bridge-related lives in @luxdao/bridge (UI, hooks, types).
// Everything brand-related lives in @luxdao/brand. This file does nothing
// but pin a config and call the SDK's mountBridge().
//
// To change behavior:
//   - brand:  ~/work/lux/brand          → bump @luxdao/brand
//   - bridge: ~/work/lux/bridge/pkg/bridge → bump @luxdao/bridge

import { mountBridge } from '@luxdao/bridge'

import { bridgeConfig } from './bridge.config'

void mountBridge({
  config: bridgeConfig,
  rootId: 'bridge-root',
})
