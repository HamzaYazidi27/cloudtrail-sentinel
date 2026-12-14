import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, exportUrl, SEVERITIES, SEVERITY_LABEL, STATUS_LABEL } from '../services/api'

describe('services/api', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('construit des URLs relatives /api pour les exports CSV et JSON', () => {
    expect(exportUrl('alerts', 'csv')).toBe('/api/alerts/export?format=csv')
    expect(exportUrl('alerts', 'json')).toBe('/api/alerts/export?format=json')
    expect(exportUrl('events', 'csv')).toBe('/api/events/export?format=csv')
  })

  it('expose les 5 niveaux de sévérité et les 4 statuts d’investigation', () => {
    expect(SEVERITIES).toEqual(['critical', 'high', 'medium', 'low', 'informational'])
    expect(SEVERITY_LABEL.critical).toBe('Critique')
    expect(STATUS_LABEL.false_positive).toBe('Faux positif')
  })

  it('interroge /api/health et retourne la charge JSON typée', async () => {
    const mockHealth = {
      status: 'ok',
      version: '1.0.0',
      database: 'sqlite',
      events: 42,
      alerts: 27,
      rules: 15,
      aws_integration_enabled: false,
      auth_enabled: false,
      synthetic_events: 42,
    }
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(mockHealth), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    const res = await api.health()
    expect(res.events).toBe(42)
    expect(res.aws_integration_enabled).toBe(false)
    expect(spy).toHaveBeenCalledWith('/api/health', expect.any(Object))
  })

  it('filtre les paramètres vides dans les requêtes paginées /api/alerts', async () => {
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ items: [], total: 0, page: 1, page_size: 25, pages: 1 }), { status: 200 }),
    )
    await api.alerts({ severity: 'critical', status: '', search: undefined, page: 2 })
    const calledUrl = String(spy.mock.calls[0][0])
    expect(calledUrl).toContain('/api/alerts?')
    expect(calledUrl).toContain('severity=critical')
    expect(calledUrl).toContain('page=2')
    expect(calledUrl).not.toContain('status=')
    expect(calledUrl).not.toContain('search=')
  })

  it('normalise les erreurs HTTP structurées et les pannes réseau en ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          detail: 'Paramètres invalides',
          errors: [{ field: 'high', message: 'doit être <= 100' }],
        }),
        { status: 422 },
      ),
    )
    await expect(api.updateSettings({})).rejects.toThrowError(/Paramètres invalides.*high: doit être <= 100/)

    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'))
    try {
      await api.health()
      expect.fail('aurait dû lever ApiError')
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError)
      expect((err as ApiError).status).toBe(0)
    }
  })
})
