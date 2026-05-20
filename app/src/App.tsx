import { Routes, Route } from 'react-router'
import Login from './pages/Login'
import NotFound from './pages/NotFound'
import Dashboard from './pages/Dashboard'
import PipelineDetail from './pages/PipelineDetail'
import ModelConfigs from './pages/ModelConfigs'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Dashboard />} />
      <Route path="/dashboard" element={<Dashboard />} />
      <Route path="/pipeline/:runId" element={<PipelineDetail />} />
      <Route path="/models" element={<ModelConfigs />} />
      <Route path="/login" element={<Login />} />
      <Route path="*" element={<NotFound />} />
    </Routes>
  )
}
