import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import {
  Card,
  EmptyState,
  ErrorState,
  Pagination,
  RiskMeter,
  SeverityBadge,
  Stat,
  StatusBadge,
} from '../components/ui'
import { Logo } from '../components/Logo'
import { HealthPill } from '../components/HealthPill'
import { Layout } from '../components/Layout'

describe('composants UI et mise en page', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('affiche les badges de sévérité et de statut en français', () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <SeverityBadge severity="low" size="xs" />
        <StatusBadge status="investigating" />
        <StatusBadge status="false_positive" />
      </div>,
    )
    expect(screen.getByText('Critique')).toBeInTheDocument()
    expect(screen.getByText('Faible')).toBeInTheDocument()
    expect(screen.getByText('En investigation')).toBeInTheDocument()
    expect(screen.getByText('Faux positif')).toBeInTheDocument()
  })

  it('affiche la jauge RiskMeter avec et sans valeur numérique', () => {
    const { rerender } = render(<RiskMeter score={98} />)
    expect(screen.getByText('98')).toBeInTheDocument()
    rerender(<RiskMeter score={40} showValue={false} />)
    expect(screen.queryByText('40')).not.toBeInTheDocument()
  })

  it('gère la pagination et désactive les flèches aux bornes', () => {
    const onPage = vi.fn()
    render(<Pagination page={1} pages={3} total={42} onPage={onPage} />)
    expect(screen.getByText(/42 résultats · page 1 \/ 3/)).toBeInTheDocument()
    const buttons = screen.getAllByRole('button')
    expect(buttons[0]).toBeDisabled()
    expect(buttons[1]).not.toBeDisabled()
    fireEvent.click(buttons[1])
    expect(onPage).toHaveBeenCalledWith(2)
  })

  it('affiche Card, Stat, EmptyState, ErrorState et déclenche onRetry', () => {
    const onRetry = vi.fn()
    render(
      <div>
        <Card title="Titre carte" subtitle="Sous-titre">
          <Stat label="Alertes critiques" value={11} tone="critical" hint="6 élevées" />
        </Card>
        <EmptyState title="Aucun événement" description="Chargez la simulation" />
        <ErrorState message="Erreur simulée" onRetry={onRetry} />
      </div>,
    )
    expect(screen.getByText('Titre carte')).toBeInTheDocument()
    expect(screen.getByText('11')).toBeInTheDocument()
    expect(screen.getByText('Aucun événement')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Réessayer' }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it('rend le logo vectoriel original et l’indicateur HealthPill connecté', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          status: 'ok',
          version: '1.0.0',
          database: 'sqlite',
          events: 42,
          alerts: 27,
          rules: 15,
          aws_integration_enabled: false,
          auth_enabled: false,
          synthetic_events: 42,
        }),
        { status: 200 },
      ),
    )
    render(
      <div>
        <Logo />
        <HealthPill />
      </div>,
    )
    expect(screen.getByLabelText('CloudTrail Sentinel')).toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getByText(/API 1\.0\.0 · 42 événements/)).toBeInTheDocument()
    })
  })

  it('affiche les modèles et le rôle lecteur, masque les paramètres administratifs', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          status: 'ok',
          version: '1.0.0',
          database: 'sqlite',
          events: 42,
          alerts: 27,
          rules: 15,
          aws_integration_enabled: false,
          auth_enabled: false,
          synthetic_events: 42,
        }),
        { status: 200 },
      ),
    )
    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <Layout />
      </MemoryRouter>,
    )
    expect(screen.getByText('Événements CloudTrail')).toBeInTheDocument()
    expect(screen.getByText('Vue IAM')).toBeInTheDocument()
    expect(screen.getByText('Règles de détection')).toBeInTheDocument()
    expect(screen.getByText('Sources de données')).toBeInTheDocument()
    expect(screen.queryByText('Paramètres')).not.toBeInTheDocument()
    expect(screen.getByText('Modèles et évaluations')).toBeInTheDocument()
    expect(screen.getByText(/reader · Laboratoire/)).toBeInTheDocument()
    expect(screen.getByText('Lecture seule')).toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getByText(/API 1\.0\.0 · 42 événements/)).toBeInTheDocument()
    })
  })
})
