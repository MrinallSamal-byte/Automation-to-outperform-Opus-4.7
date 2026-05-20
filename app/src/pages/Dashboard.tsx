import { useState } from 'react'
import { useNavigate } from 'react-router'
import { trpc } from '@/providers/trpc'
import { useAuth } from '@/hooks/useAuth'
import {
  Shield,
  Play,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Activity,
  GitBranch,
  ChevronRight,
  Database,
  Cpu,
  Lock,
  Loader2,
  ShieldCheck,
  Scan,
  FileSearch,
  Users,
  Settings,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

function PhaseBadge({ phase }: { phase: string }) {
  const colors: Record<string, string> = {
    reconnaissance: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
    threat_analysis: 'bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200',
    remediation: 'bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200',
    icl_cycle_1: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200',
    icl_cycle_2: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200',
    icl_cycle_3: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200',
    sandbox: 'bg-cyan-100 text-cyan-800 dark:bg-cyan-900 dark:text-cyan-200',
    commit: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200',
    halted: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
    human_escalation: 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200',
  }
  return (
    <Badge className={colors[phase] ?? 'bg-gray-100 text-gray-800'} variant="secondary">
      {phase.replace(/_/g, ' ')}
    </Badge>
  )
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { user, logout } = useAuth({ redirectOnUnauthenticated: true })
  const [repoUrl, setRepoUrl] = useState('')
  const [dialogOpen, setDialogOpen] = useState(false)

  const utils = trpc.useUtils()
  const { data: stats } = trpc.sentinel.getDashboardStats.useQuery()
  const { data: runsData } = trpc.sentinel.listRuns.useQuery({ limit: 20, offset: 0 })
  const startMutation = trpc.sentinel.startPipeline.useMutation({
    onSuccess: () => {
      utils.sentinel.listRuns.invalidate()
      utils.sentinel.getDashboardStats.invalidate()
      setRepoUrl('')
      setDialogOpen(false)
    },
  })

  const handleStart = () => {
    if (!repoUrl.trim()) return
    startMutation.mutate({ repositoryUrl: repoUrl.trim() })
  }

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      {/* Header */}
      <header className="sticky top-0 z-50 border-b bg-white/80 dark:bg-gray-950/80 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield className="w-7 h-7 text-emerald-600" />
            <div>
              <h1 className="text-lg font-bold tracking-tight">Sentinel Loop</h1>
              <p className="text-xs text-muted-foreground -mt-0.5">v3.0 Agentic Security Pipeline</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <Button variant="ghost" size="sm" onClick={() => navigate('/models')}>
              <Settings className="w-4 h-4 mr-1.5" />
              Models
            </Button>
            <Separator orientation="vertical" className="h-6" />
            <div className="flex items-center gap-2 text-sm">
              <Users className="w-4 h-4 text-muted-foreground" />
              <span className="text-muted-foreground">{user?.name ?? 'Guest'}</span>
            </div>
            <Button variant="outline" size="sm" onClick={logout}>
              Logout
            </Button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 py-8 space-y-8">
        {/* Hero Section */}
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-2xl font-bold">Security Operations Center</h2>
            <p className="text-muted-foreground mt-1">
              Multi-model agentic vulnerability detection, analysis, and remediation
            </p>
          </div>
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button size="lg" className="gap-2">
                <Play className="w-4 h-4" />
                New Pipeline
              </Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-lg">
              <DialogHeader>
                <DialogTitle>Start Security Pipeline</DialogTitle>
                <DialogDescription>
                  Enter a repository URL to begin the 6-phase Sentinel Loop security analysis.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-4">
                <div>
                  <label className="text-sm font-medium mb-1.5 block">Repository URL</label>
                  <Input
                    placeholder="https://github.com/org/repo"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                  />
                </div>
                <div className="bg-muted/50 rounded-lg p-3 text-sm space-y-2">
                  <div className="flex items-center gap-2 text-muted-foreground">
                    <ShieldCheck className="w-4 h-4" />
                    <span>Pipeline will execute 6 phases with triple-gate verification</span>
                  </div>
                  <div className="flex items-center gap-2 text-muted-foreground">
                    <Lock className="w-4 h-4" />
                    <span>All 3 ICL consensus cycles will run automatically</span>
                  </div>
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setDialogOpen(false)}>
                  Cancel
                </Button>
                <Button
                  onClick={handleStart}
                  disabled={!repoUrl.trim() || startMutation.isPending}
                >
                  {startMutation.isPending && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
                  Start Pipeline
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>

        {/* Stats Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">Total Runs</CardTitle>
              <Database className="w-4 h-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{stats?.totalRuns ?? 0}</div>
              <div className="flex gap-2 mt-1.5">
                <span className="text-xs text-emerald-600 flex items-center gap-1">
                  <CheckCircle className="w-3 h-3" /> {stats?.completedRuns ?? 0}
                </span>
                <span className="text-xs text-red-500 flex items-center gap-1">
                  <XCircle className="w-3 h-3" /> {stats?.haltedRuns ?? 0}
                </span>
                <span className="text-xs text-amber-500 flex items-center gap-1">
                  <Activity className="w-3 h-3" /> {stats?.inProgressRuns ?? 0}
                </span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">Vulnerabilities</CardTitle>
              <AlertTriangle className="w-4 h-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{stats?.totalVulnerabilities ?? 0}</div>
              <div className="flex gap-2 mt-1.5">
                <span className="text-xs text-red-600 flex items-center gap-1">
                  <Shield className="w-3 h-3" /> {stats?.criticalVulns ?? 0} critical
                </span>
                <span className="text-xs text-orange-500 flex items-center gap-1">
                  <AlertTriangle className="w-3 h-3" /> {stats?.highVulns ?? 0} high
                </span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">Audit Trail</CardTitle>
              <Lock className="w-4 h-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{stats?.totalAuditEntries ?? 0}</div>
              <p className="text-xs text-muted-foreground mt-1.5">Immutable Merkle-anchored entries</p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">Active Models</CardTitle>
              <Cpu className="w-4 h-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">6</div>
              <p className="text-xs text-muted-foreground mt-1.5">4 tiers with fallback chains</p>
            </CardContent>
          </Card>
        </div>

        {/* Phase Distribution */}
        {stats?.phaseDistribution && Object.keys(stats.phaseDistribution).length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <Scan className="w-4 h-4" />
                Phase Distribution
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                {Object.entries(stats.phaseDistribution).map(([phase]) => (
                  <PhaseBadge key={phase} phase={phase} />
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {/* Pipeline Runs Table */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base flex items-center gap-2">
              <GitBranch className="w-4 h-4" />
              Pipeline Runs
            </CardTitle>
            <Button variant="outline" size="sm" onClick={() => { utils.sentinel.listRuns.invalidate(); utils.sentinel.getDashboardStats.invalidate(); }}>
              <Activity className="w-3.5 h-3.5 mr-1" />
              Refresh
            </Button>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Run ID</TableHead>
                  <TableHead>Repository</TableHead>
                  <TableHead>Phase</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runsData?.runs?.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={6} className="text-center py-8 text-muted-foreground">
                      <FileSearch className="w-8 h-8 mx-auto mb-2 opacity-50" />
                      No pipeline runs yet. Start a new pipeline to begin.
                    </TableCell>
                  </TableRow>
                )}
                {runsData?.runs?.map((run) => (
                  <TableRow
                    key={run.runId}
                    className="cursor-pointer hover:bg-muted/50"
                    onClick={() => navigate(`/pipeline/${run.runId}`)}
                  >
                    <TableCell className="font-mono text-xs">{run.runId.slice(0, 20)}...</TableCell>
                    <TableCell className="max-w-[200px] truncate">{run.repositoryUrl}</TableCell>
                    <TableCell>
                      <PhaseBadge phase={run.currentPhase} />
                    </TableCell>
                    <TableCell>
                      {run.currentPhase === 'commit' ? (
                        <span className="flex items-center gap-1 text-emerald-600 text-sm">
                          <CheckCircle className="w-3.5 h-3.5" /> Complete
                        </span>
                      ) : run.currentPhase === 'halted' || run.currentPhase === 'human_escalation' ? (
                        <span className="flex items-center gap-1 text-red-500 text-sm">
                          <XCircle className="w-3.5 h-3.5" /> {run.haltReason?.slice(0, 40) ?? 'Halted'}
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-amber-500 text-sm">
                          <Loader2 className="w-3.5 h-3.5 animate-spin" /> In Progress
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {run.createdAt ? new Date(run.createdAt).toLocaleString() : '-'}
                    </TableCell>
                    <TableCell>
                      <ChevronRight className="w-4 h-4 text-muted-foreground" />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        {/* Architecture Overview */}
        <Card className="bg-gradient-to-br from-gray-900 to-gray-800 text-white border-0">
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <Shield className="w-5 h-5 text-emerald-400" />
              Sentinel Loop Architecture
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
              {[
                { phase: 'Phase 1', name: 'Reconnaissance', models: 'Kimi K2.6 + DeepSeek', icon: Scan, color: 'text-blue-400' },
                { phase: 'Phase 2', name: 'Threat Analysis', models: 'Opus 4.7 + GPT-5.5', icon: AlertTriangle, color: 'text-amber-400' },
                { phase: 'Phase 3', name: 'Remediation', models: 'Kimi + DeepScan', icon: Shield, color: 'text-purple-400' },
                { phase: 'Phase 4', name: 'ICL Cycles 1-2', models: 'Opus + GPT Debate', icon: Lock, color: 'text-indigo-400' },
                { phase: 'Phase 5', name: 'Sandbox + ICL 3', models: 'Firecracker VM', icon: Cpu, color: 'text-cyan-400' },
                { phase: 'Phase 6', name: 'Commit', models: 'Atomic + Merkle', icon: CheckCircle, color: 'text-emerald-400' },
              ].map((step) => (
                <div key={step.phase} className="bg-white/10 rounded-lg p-3 text-center space-y-2">
                  <p className="text-xs text-gray-400 font-medium">{step.phase}</p>
                  <step.icon className={`w-6 h-6 mx-auto ${step.color}`} />
                  <p className="text-sm font-semibold">{step.name}</p>
                  <p className="text-xs text-gray-400">{step.models}</p>
                </div>
              ))}
            </div>
            <div className="bg-white/5 rounded-lg p-4 space-y-2">
              <h4 className="text-sm font-semibold text-emerald-400 flex items-center gap-2">
                <Lock className="w-4 h-4" />
                Philosophical Invariants
              </h4>
              <ul className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs text-gray-300">
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />No prediction without full context</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Verify thrice before mutation</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Sandbox always</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Iterative consensus loop</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Iterate until clean (&gt;=0.95)</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Append-only audit trail</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Fail-closed on any error</li>
                <li className="flex items-start gap-2"><CheckCircle className="w-3 h-3 text-emerald-400 mt-0.5 shrink-0" />Merkle-anchored integrity</li>
              </ul>
            </div>
          </CardContent>
        </Card>
      </main>
    </div>
  )
}
