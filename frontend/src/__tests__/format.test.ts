import { describe, expect, it } from 'vitest'
import {
  categoryLabel,
  categoryShort,
  fmtDate,
  fmtDateTime,
  fmtNumber,
  fmtTime,
  relTime,
  truncate,
} from '../utils/format'

describe('utils/format', () => {
  it('retourne un tiret cadratin sur entrée vide ou nulle', () => {
    expect(fmtDate(undefined)).toBe('—')
    expect(fmtDate(null)).toBe('—')
    expect(fmtDateTime('')).toBe('—')
    expect(fmtTime(null)).toBe('—')
    expect(relTime(undefined)).toBe('—')
    expect(truncate(null)).toBe('—')
  })

  it('conserve la chaîne brute si la date est invalide', () => {
    expect(fmtDate('non-une-date')).toBe('non-une-date')
    expect(fmtDateTime('invalide')).toBe('invalide')
    expect(fmtTime('invalide')).toBe('invalide')
    expect(relTime('invalide')).toBe('invalide')
  })

  it('formate correctement une date ISO CloudTrail valide', () => {
    const iso = '2026-11-20T20:15:02Z'
    expect(fmtDate(iso)).toContain('2026')
    expect(fmtDateTime(iso)).toMatch(/nov/i)
    expect(fmtTime(iso)).toMatch(/\d{2}:\d{2}:\d{2}/)
  })

  it('calcule les durées relatives en français', () => {
    const now = Date.now()
    expect(relTime(new Date(now - 10_000).toISOString())).toBe("à l'instant")
    expect(relTime(new Date(now - 15 * 60_000).toISOString())).toBe('il y a 15 min')
    expect(relTime(new Date(now - 3 * 3600_000).toISOString())).toBe('il y a 3 h')
    expect(relTime(new Date(now - 4 * 86_400_000).toISOString())).toBe('il y a 4 j')
  })

  it('tronque les chaînes longues avec points de suspension', () => {
    expect(truncate('arn:aws:iam::111122223333:user/alice', 20)).toHaveLength(20)
    expect(truncate('arn:aws:iam::111122223333:user/alice', 20).endsWith('…')).toBe(true)
    expect(truncate('court', 20)).toBe('court')
  })

  it('formate les nombres selon la locale française', () => {
    expect(fmtNumber(42)).toBe('42')
    expect(fmtNumber(12500).replace(/\s/g, ' ')).toBe('12 500')
  })

  it('traduit les 10 catégories de règles IAM en libellés longs et courts', () => {
    const categories = [
      'privilege_escalation',
      'excessive_permissions',
      'credential_exposure',
      'policy_modification',
      'logging_tampering',
      'root_activity',
      'authentication',
      'network_anomaly',
      'suspicious_sequence',
      'defense_evasion',
    ]
    for (const cat of categories) {
      expect(categoryLabel(cat)).not.toBe(cat)
      expect(categoryShort(cat)).not.toBe(cat)
    }
    expect(categoryLabel('custom_cat')).toBe('custom_cat')
    expect(categoryShort('custom_cat')).toBe('custom_cat')
  })
})
