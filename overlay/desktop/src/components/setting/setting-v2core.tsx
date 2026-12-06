import { Box, Button, TextField, Typography } from '@mui/material'
import { invoke } from '@tauri-apps/api/core'
import { useCallback, useEffect, useMemo, useState } from 'react'

import { showNotice } from '@/services/notice-service'

import { SettingItem, SettingList } from './mods/setting-comp'

interface NodeView {
  index: number
  name: string
  scheme: string
  server: string
  port: number
}

interface ProfileInfo {
  uid: string
  nodes: NodeView[]
  selected: number
  running: boolean
  port: number
}

interface Delay {
  index: number
  latency_ms: number
  error: string | null
}

interface Props {
  onError?: (err: any) => void
}

const MAX_RENDER = 80

const SettingV2Core = ({ onError }: Props) => {
  const [info, setInfo] = useState<ProfileInfo | null>(null)
  const [busy, setBusy] = useState(false)
  const [keyword, setKeyword] = useState('')
  const [latency, setLatency] = useState<Record<number, string>>({})

  const load = useCallback(async () => {
    try {
      const profiles = await invoke<{ current?: string | null }>('get_profiles')
      const uid = profiles?.current
      if (!uid) {
        setInfo(null)
        return
      }
      const data = await invoke<ProfileInfo>('v2_nodes', { uid })
      setInfo(data)
    } catch {
      setInfo(null)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const filtered = useMemo(() => {
    if (!info) return []
    const key = keyword.trim().toLowerCase()
    const list = key
      ? info.nodes.filter(
          (node) =>
            node.name.toLowerCase().includes(key) ||
            node.server.toLowerCase().includes(key) ||
            node.scheme.toLowerCase().includes(key),
        )
      : info.nodes
    return list.slice(0, MAX_RENDER)
  }, [info, keyword])

  const onSelect = async (index: number) => {
    if (!info) return
    setBusy(true)
    try {
      const data = await invoke<ProfileInfo>('v2_select', { uid: info.uid, index })
      setInfo(data)
      showNotice.success(`已切换到：${data.nodes[index]?.name ?? index}`)
    } catch (error) {
      onError?.(error)
    } finally {
      setBusy(false)
    }
  }

  const onTest = async () => {
    if (!info) return
    setBusy(true)
    try {
      const indices = filtered.map((node) => node.index)
      const list = await invoke<Delay[]>('v2_test_delay', {
        uid: info.uid,
        indices,
        timeoutMs: 2000,
      })
      const next: Record<number, string> = {}
      list.forEach((item) => {
        next[item.index] = item.latency_ms >= 0 ? `${item.latency_ms} ms` : '超时'
      })
      setLatency((prev) => ({ ...prev, ...next }))
    } catch (error) {
      onError?.(error)
    } finally {
      setBusy(false)
    }
  }

  const total = info?.nodes.length ?? 0
  const selectedName = info ? info.nodes[info.selected]?.name : undefined

  return (
    <SettingList title="节点（v2ray 链接）">
      <SettingItem
        label="当前节点"
        secondary={
          total
            ? `共 ${total} 个节点 · 内核 ${info?.running ? '已运行' : '未运行'} · 本地 socks 127.0.0.1:${info?.port}`
            : '当前订阅不是 v2ray 节点链接列表'
        }
      >
        <Typography variant="body2" noWrap sx={{ maxWidth: 320, opacity: 0.85 }}>
          {selectedName ?? '—'}
        </Typography>
      </SettingItem>

      {total > 0 && (
        <>
          <SettingItem label="筛选与测速">
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <TextField
                size="small"
                value={keyword}
                placeholder="节点名 / 地址 / 协议"
                onChange={(event) => setKeyword(event.target.value)}
                sx={{ width: 220 }}
              />
              <Button size="small" disabled={busy || filtered.length === 0} onClick={onTest}>
                测速
              </Button>
            </Box>
          </SettingItem>

          <Box sx={{ maxHeight: 360, overflow: 'auto', px: 2, pb: 1 }}>
            {filtered.map((node) => {
              const active = node.index === info?.selected
              return (
                <Box
                  key={node.index}
                  onClick={() => {
                    if (!busy) void onSelect(node.index)
                  }}
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 1,
                    py: 0.5,
                    px: 1,
                    borderRadius: 1,
                    cursor: 'pointer',
                    backgroundColor: active ? 'action.selected' : 'transparent',
                    '&:hover': { backgroundColor: 'action.hover' },
                  }}
                >
                  <Typography variant="caption" sx={{ minWidth: 42, opacity: 0.6 }}>
                    {node.scheme}
                  </Typography>
                  <Typography variant="body2" noWrap sx={{ flex: 1 }}>
                    {node.name}
                  </Typography>
                  <Typography variant="caption" sx={{ minWidth: 52, textAlign: 'right', opacity: 0.7 }}>
                    {latency[node.index] ?? ''}
                  </Typography>
                </Box>
              )
            })}
            {total > filtered.length && (
              <Typography variant="caption" sx={{ display: 'block', py: 1, opacity: 0.6 }}>
                仅显示前 {filtered.length} 个，输入关键词缩小范围
              </Typography>
            )}
          </Box>
        </>
      )}
    </SettingList>
  )
}

export default SettingV2Core
