import { Box, Button, MenuItem, Select, Typography } from '@mui/material'
import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Switch } from '@/components/base'
import type { WslStatus } from '@/services/bindings'
import { showNotice } from '@/services/notice-service'
import {
  disableWslProxy,
  enableWslProxy,
  getWslStatus,
  testWslProxy,
} from '@/services/wsl'

import { SettingItem, SettingList } from './mods/setting-comp'

interface Props {
  onError?: (err: any) => void
}

const SettingWsl = ({ onError }: Props) => {
  const { t } = useTranslation()

  const [status, setStatus] = useState<WslStatus | null>(null)
  const [distro, setDistro] = useState('')
  const [enabled, setEnabled] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const info = await getWslStatus()
      setStatus(info)
      const current = info.active_distro || info.distros[0] || ''
      setDistro(current)
      setEnabled(Boolean(info.active_distro))
    } catch (error) {
      onError?.(error)
    }
  }, [onError])

  useEffect(() => {
    void load()
  }, [load])

  const onToggle = async (next: boolean) => {
    if (!distro) return
    setBusy(true)
    try {
      if (next) {
        const result = await enableWslProxy(distro)
        setEnabled(true)
        showNotice.success(`${result.host} → ${result.script}`)
      } else {
        await disableWslProxy(distro)
        setEnabled(false)
        showNotice.success(t('settings.sections.wsl.disabled'))
      }
    } catch (error) {
      onError?.(error)
    } finally {
      setBusy(false)
    }
  }

  const onTest = async () => {
    if (!distro) return
    setBusy(true)
    try {
      const output = await testWslProxy(distro)
      showNotice.success(output || 'ok')
    } catch (error) {
      onError?.(error)
    } finally {
      setBusy(false)
    }
  }

  const supported = status?.supported ?? false

  return (
    <SettingList title={t('settings.sections.wsl.title')}>
      <SettingItem label={t('settings.sections.wsl.distro')} secondary={t('settings.sections.wsl.hint')}>
        {supported ? (
          <Select
            size="small"
            value={distro}
            disabled={busy}
            onChange={(event) => setDistro(event.target.value)}
            sx={{ minWidth: 180 }}
          >
            {status?.distros.map((name) => (
              <MenuItem key={name} value={name}>
                {name}
              </MenuItem>
            ))}
          </Select>
        ) : (
          <Typography variant="body2" sx={{ opacity: 0.7 }}>
            {t('settings.sections.wsl.unsupported')}
          </Typography>
        )}
      </SettingItem>

      <SettingItem label={t('settings.sections.wsl.enable')}>
        <Switch
          edge="end"
          checked={enabled}
          disabled={busy || !supported}
          onChange={(event) => {
            void onToggle(event.target.checked)
          }}
        />
      </SettingItem>

      <SettingItem label={t('settings.sections.wsl.test')}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Typography variant="body2" sx={{ opacity: 0.7 }}>
            {supported && status?.host ? status.host : ''}
          </Typography>
          <Button size="small" disabled={busy || !supported} onClick={onTest}>
            {t('settings.sections.wsl.testAction')}
          </Button>
        </Box>
      </SettingItem>
    </SettingList>
  )
}

export default SettingWsl
