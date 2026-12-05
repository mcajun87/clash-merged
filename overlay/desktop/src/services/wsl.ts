import type { WslEnableResult, WslProxyRequest, WslStatus } from './bindings'
import { commands } from './bindings'

export async function getWslStatus(): Promise<WslStatus> {
  return commands.wslStatus()
}

function buildRequest(distro: string, socks = false): WslProxyRequest {
  return { distro, port: null, socks }
}

export async function enableWslProxy(distro: string): Promise<WslEnableResult> {
  return commands.wslEnable(buildRequest(distro))
}

export async function disableWslProxy(distro?: string): Promise<void> {
  await commands.wslDisable(distro && distro.length > 0 ? distro : null)
}

export async function testWslProxy(distro: string): Promise<string> {
  return commands.wslCheck(buildRequest(distro))
}
