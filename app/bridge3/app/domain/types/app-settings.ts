import { type Network } from '@luxdao/core'

interface AppSettings {
  networks: Network[]
  swapPairs: Record<string, string[]>
}

export {
  type AppSettings as default
}

