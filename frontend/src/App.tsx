import { Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import Models from './pages/Models'
import {user} from './Session'
import Dashboard from './pages/Dashboard'
import Events from './pages/Events'
import Alerts from './pages/Alerts'
import AlertDetail from './pages/AlertDetail'
import IamOverview from './pages/IamOverview'
import Rules from './pages/Rules'
import DataSources from './pages/DataSources'
import Settings from './pages/Settings'

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="events" element={<Events />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="alerts/:alertId" element={<AlertDetail />} />
        <Route path="iam" element={<IamOverview />} />
        <Route path="rules" element={<Rules />} />
        <Route path="sources" element={<DataSources />} />
        <Route path="models" element={<Models />} />
        <Route path="settings" element={user.role==="admin"?<Settings />:<Navigate to="/" replace/>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
