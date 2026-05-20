import { useParams, useNavigate } from 'react-router'
import { trpc } from '@/providers/trpc'
import { useAuth } from '@/hooks/useAuth'
import {
  Shield,
  ChevronLeft,
  GitBranch,
  Clock,
  Activity,
  CheckCircle,
  XCircle,
  Loader2,
  Lock,
  FileText,
  AlertTriangle,
  ShieldCheck,
  Cpu,
  Scan,
  ScrollText,
  GitCommit,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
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

function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500 text-white',
    high: 'bg-orange-500 text-white',
    medium: 'bg-yellow-500 text-white',
    low: 'bg-blue-400 text-white',
    info: 'bg-gray-400 text-white',
  }
  return <Badge className={colors[severity] ?? ''}>{severity}</Badge>
}

function GateBadge({ status }: { status: string }) {
  if (status === 'passed')
    return <Badge className="bg-emerald-500 text-white"><CheckCircle className="w-3 h-3 mr-1" /> Passed</Badge>
  if (status === 'failed')
    return <Badge className="bg-red-500 text-white"><XCircle className="w-3 h-3 mr-1" /> Failed</Badge>
  return <Badge variant="secondary"><Loader2 className="w-3 h-3 mr-1 animate-spin" /> Pending</Badge>
}

export default function PipelineDetail() {
  const { runId } = useParams<{ runId: string }>()
  const navigate = useNavigate()
  useAuth({ redirectOnUnauthenticated: true })

  const { data: run } = trpc.sentinel.getRun.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: candidates } = trpc.sentinel.listCandidates.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: reconReport } = trpc.sentinel.getReconnaissanceReport.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: threatReport } = trpc.sentinel.getThreatAnalysisReport.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: patch } = trpc.sentinel.getProposedPatch.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: iclCycles } = trpc.sentinel.listIclCycles.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: gates } = trpc.sentinel.listGates.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: auditTrail } = trpc.sentinel.getAuditTrail.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: chainVerification } = trpc.sentinel.verifyAuditChain.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )
  const { data: sandboxes } = trpc.sentinel.getSandboxExecutions.useQuery(
    { runId: runId! },
    { enabled: !!runId }
  )

  if (!run) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      {/* Header */}
      <header className="sticky top-0 z-50 border-b bg-white/80 dark:bg-gray-950/80 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Button variant="ghost" size="sm" onClick={() => navigate('/')}>
              <ChevronLeft className="w-4 h-4 mr-1" />
              Back
            </Button>
            <Shield className="w-6 h-6 text-emerald-600" />
            <h1 className="text-lg font-bold tracking-tight">Pipeline Detail</h1>
          </div>
          <PhaseBadge phase={run.currentPhase} />
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 py-8 space-y-8">
        {/* Run Overview */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <GitBranch className="w-4 h-4" />
              Run Overview
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="space-y-3">
              <div>
                <p className="text-xs text-muted-foreground">Run ID</p>
                <p className="font-mono text-sm">{run.runId}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Repository</p>
                <p className="text-sm truncate">{run.repositoryUrl}</p>
              </div>
            </div>
            <div className="space-y-3">
              <div>
                <p className="text-xs text-muted-foreground">Fingerprint</p>
                <p className="font-mono text-xs">{run.repositoryFingerprint?.slice(0, 32)}...</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Created</p>
                <p className="text-sm">{run.createdAt ? new Date(run.createdAt).toLocaleString() : '-'}</p>
              </div>
            </div>
            <div className="space-y-3">
              <div>
                <p className="text-xs text-muted-foreground">Merkle Root</p>
                <p className="font-mono text-xs">{run.merkleRoot ? `${run.merkleRoot.slice(0, 24)}...` : 'Pending'}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Chain Integrity</p>
                <div className="flex items-center gap-1.5">
                  {chainVerification?.valid ? (
                    <span className="text-emerald-600 text-sm flex items-center gap-1">
                      <Lock className="w-3.5 h-3.5" /> Verified
                    </span>
                  ) : (
                    <span className="text-amber-500 text-sm flex items-center gap-1">
                      <Activity className="w-3.5 h-3.5" /> Pending
                    </span>
                  )}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Phase Progress */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Activity className="w-4 h-4" />
              Phase Progress
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              {[
                { name: 'Recon', phase: 'reconnaissance', icon: Scan },
                { name: 'Threat', phase: 'threat_analysis', icon: AlertTriangle },
                { name: 'Remediate', phase: 'remediation', icon: ShieldCheck },
                { name: 'ICL 1', phase: 'icl_cycle_1', icon: Lock },
                { name: 'ICL 2', phase: 'icl_cycle_2', icon: Lock },
                { name: 'Sandbox', phase: 'sandbox', icon: Cpu },
                { name: 'ICL 3', phase: 'icl_cycle_3', icon: Lock },
                { name: 'Commit', phase: 'commit', icon: GitCommit },
              ].map((step, idx, arr) => {
                const phaseOrder = ['reconnaissance', 'threat_analysis', 'remediation', 'icl_cycle_1', 'icl_cycle_2', 'sandbox', 'icl_cycle_3', 'commit']
                const currentIdx = phaseOrder.indexOf(run.currentPhase)
                const isActive = phaseOrder.indexOf(step.phase) === currentIdx
                const isCompleted = phaseOrder.indexOf(step.phase) < currentIdx || run.currentPhase === 'commit'
                const isHalted = run.currentPhase === 'halted' || run.currentPhase === 'human_escalation'

                return (
                  <div key={step.phase} className="flex items-center">
                    <div className="flex flex-col items-center gap-1.5">
                      <div className={`w-8 h-8 rounded-full flex items-center justify-center ${
                        isHalted && isActive ? 'bg-red-500 text-white' :
                        isCompleted ? 'bg-emerald-500 text-white' :
                        isActive ? 'bg-amber-500 text-white' :
                        'bg-gray-200 text-gray-500 dark:bg-gray-700'
                      }`}>
                        {isHalted && isActive ? <XCircle className="w-4 h-4" /> :
                         isCompleted ? <CheckCircle className="w-4 h-4" /> :
                         <step.icon className="w-4 h-4" />}
                      </div>
                      <span className={`text-xs font-medium ${isActive ? 'text-foreground' : 'text-muted-foreground'}`}>
                        {step.name}
                      </span>
                    </div>
                    {idx < arr.length - 1 && (
                      <div className={`w-8 h-0.5 mx-1 ${
                        isCompleted ? 'bg-emerald-500' : 'bg-gray-200 dark:bg-gray-700'
                      }`} />
                    )}
                  </div>
                )
              })}
            </div>
          </CardContent>
        </Card>

        {/* Main Content Tabs */}
        <Tabs defaultValue="vulnerabilities">
          <TabsList className="grid w-full grid-cols-6">
            <TabsTrigger value="vulnerabilities">
              <AlertTriangle className="w-3.5 h-3.5 mr-1.5" />
              Vulnerabilities
            </TabsTrigger>
            <TabsTrigger value="gates">
              <ShieldCheck className="w-3.5 h-3.5 mr-1.5" />
              Gates
            </TabsTrigger>
            <TabsTrigger value="icl">
              <Lock className="w-3.5 h-3.5 mr-1.5" />
              ICL Cycles
            </TabsTrigger>
            <TabsTrigger value="sandbox">
              <Cpu className="w-3.5 h-3.5 mr-1.5" />
              Sandbox
            </TabsTrigger>
            <TabsTrigger value="audit">
              <ScrollText className="w-3.5 h-3.5 mr-1.5" />
              Audit Trail
            </TabsTrigger>
            <TabsTrigger value="reports">
              <FileText className="w-3.5 h-3.5 mr-1.5" />
              Reports
            </TabsTrigger>
          </TabsList>

          {/* Vulnerabilities Tab */}
          <TabsContent value="vulnerabilities">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Vulnerability Candidates</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>CWE</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Location</TableHead>
                      <TableHead>Description</TableHead>
                      <TableHead>Model</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(!candidates || candidates.length === 0) && (
                      <TableRow>
                        <TableCell colSpan={6} className="text-center py-8 text-muted-foreground">
                          No vulnerability candidates found yet.
                        </TableCell>
                      </TableRow>
                    )}
                    {candidates?.map((c) => (
                      <TableRow key={c.candidateId}>
                        <TableCell className="font-mono text-xs">{c.cweId ?? 'N/A'}</TableCell>
                        <TableCell><SeverityBadge severity={c.severity} /></TableCell>
                        <TableCell className="text-sm">{(c.confidence * 100).toFixed(0)}%</TableCell>
                        <TableCell className="text-xs font-mono max-w-[200px] truncate">
                          {c.filePath}:{c.lineStart}
                        </TableCell>
                        <TableCell className="text-sm max-w-[300px] truncate">{c.description}</TableCell>
                        <TableCell className="text-xs">{c.modelAttribution}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Gates Tab */}
          <TabsContent value="gates">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Triple-Gate Verification</CardTitle>
              </CardHeader>
              <CardContent className="space-y-6">
                {(!gates || gates.length === 0) && (
                  <div className="text-center py-8 text-muted-foreground">
                    No gate verifications recorded yet.
                  </div>
                )}
                {gates?.map((g) => (
                  <div key={`${g.gateId}-${g.verifier}`} className="space-y-2">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm font-semibold">{g.gateId.replace(/_/g, ' ').toUpperCase()}</p>
                        <p className="text-xs text-muted-foreground">Verifier: {g.verifier}</p>
                      </div>
                      <GateBadge status={g.status} />
                    </div>
                    <div className="bg-muted rounded p-2 text-xs font-mono">
                      Checksum: {g.checksum?.slice(0, 32)}...
                    </div>
                    <Separator />
                  </div>
                ))}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ICL Cycles Tab */}
          <TabsContent value="icl">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Iterative Consensus Loops</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {(!iclCycles || iclCycles.length === 0) && (
                  <div className="text-center py-8 text-muted-foreground">
                    No ICL cycles recorded yet.
                  </div>
                )}
                {iclCycles?.map((cycle) => (
                  <div key={cycle.cycleId} className="border rounded-lg p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Lock className="w-4 h-4 text-indigo-500" />
                        <span className="font-semibold">ICL Cycle {cycle.cycleNumber}</span>
                        {cycle.completed ? (
                          <Badge className="bg-emerald-500 text-white"><CheckCircle className="w-3 h-3 mr-1" /> Complete</Badge>
                        ) : (
                          <Badge variant="secondary"><Clock className="w-3 h-3 mr-1" /> In Progress</Badge>
                        )}
                      </div>
                      <span className="text-sm font-medium">
                        Confidence: {(cycle.unifiedConfidence * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div className="bg-muted/50 rounded p-3">
                        <p className="text-xs text-muted-foreground mb-1">Opus 4.7 Conclusion</p>
                        <p className="font-medium capitalize">{cycle.opusConclusion.replace(/_/g, ' ')}</p>
                      </div>
                      <div className="bg-muted/50 rounded p-3">
                        <p className="text-xs text-muted-foreground mb-1">GPT-5.5 Conclusion</p>
                        <p className="font-medium capitalize">{cycle.gptConclusion.replace(/_/g, ' ')}</p>
                      </div>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-sm">
                        Unified: <span className="font-semibold capitalize">{cycle.unifiedConclusion.replace(/_/g, ' ')}</span>
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {cycle.debateRounds.length} debate rounds
                      </span>
                    </div>
                    {cycle.debateRounds.length > 0 && (
                      <div className="space-y-2">
                        <p className="text-xs font-semibold text-muted-foreground">Debate Rounds</p>
                        {cycle.debateRounds.map((round, idx) => (
                          <div key={idx} className="bg-muted/30 rounded p-2 text-xs">
                            <span className="font-semibold">Round {round.roundNumber}:</span>{' '}
                            {round.opusArguments.length} Opus args, {round.gptArguments.length} GPT args
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Sandbox Tab */}
          <TabsContent value="sandbox">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Sandbox Executions</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {(!sandboxes || sandboxes.length === 0) && (
                  <div className="text-center py-8 text-muted-foreground">
                    No sandbox executions recorded yet.
                  </div>
                )}
                {sandboxes?.map((sb) => (
                  <div key={sb.executionId} className="border rounded-lg p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Cpu className="w-4 h-4 text-cyan-500" />
                        <span className="font-mono text-xs">{sb.executionId}</span>
                      </div>
                      <Badge variant="secondary">{sb.vmType}</Badge>
                    </div>
                    <div className="grid grid-cols-3 gap-3">
                      <div className="bg-muted/50 rounded p-2 text-center">
                        <p className="text-lg font-bold">{sb.testsPassed}/{sb.testsTotal}</p>
                        <p className="text-xs text-muted-foreground">Tests</p>
                      </div>
                      <div className="bg-muted/50 rounded p-2 text-center">
                        <p className="text-lg font-bold">{sb.fuzzingInputsTested}</p>
                        <p className="text-xs text-muted-foreground">Fuzzing Inputs</p>
                      </div>
                      <div className="bg-muted/50 rounded p-2 text-center">
                        <p className="text-lg font-bold">{sb.buildWarnings}</p>
                        <p className="text-xs text-muted-foreground">Build Warnings</p>
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        {sb.buildSuccess ? <CheckCircle className="w-3 h-3 text-emerald-500" /> : <XCircle className="w-3 h-3 text-red-500" />}
                        Build Success
                      </div>
                      <div className="flex items-center gap-2">
                        {sb.testSuitePassed ? <CheckCircle className="w-3 h-3 text-emerald-500" /> : <XCircle className="w-3 h-3 text-red-500" />}
                        Test Suite
                      </div>
                      <div className="flex items-center gap-2">
                        {sb.securityTestsPassed ? <CheckCircle className="w-3 h-3 text-emerald-500" /> : <XCircle className="w-3 h-3 text-red-500" />}
                        Security Tests
                      </div>
                      <div className="flex items-center gap-2">
                        {sb.fuzzingTestsPassed ? <CheckCircle className="w-3 h-3 text-emerald-500" /> : <XCircle className="w-3 h-3 text-red-500" />}
                        Fuzzing Tests
                      </div>
                    </div>
                    {sb.executionLog && (
                      <div className="bg-gray-950 text-gray-300 rounded p-3 text-xs font-mono max-h-64 overflow-y-auto">
                        <pre>{String(sb.executionLog)}</pre>
                      </div>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Audit Trail Tab */}
          <TabsContent value="audit">
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <ScrollText className="w-4 h-4" />
                    Immutable Audit Trail
                  </span>
                  {chainVerification?.valid && (
                    <Badge className="bg-emerald-500 text-white">
                      <Lock className="w-3 h-3 mr-1" /> Chain Verified
                    </Badge>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {(!auditTrail || auditTrail.length === 0) && (
                  <div className="text-center py-8 text-muted-foreground">
                    No audit entries recorded yet.
                  </div>
                )}
                {auditTrail?.map((entry, idx) => (
                  <div key={entry.entryId} className="border rounded-lg p-3 space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono bg-muted px-1.5 py-0.5 rounded">#{idx + 1}</span>
                        <span className="text-sm font-semibold">{entry.eventType}</span>
                        <Badge variant="outline" className="text-xs">{entry.phase}</Badge>
                      </div>
                      <span className="text-xs text-muted-foreground">
                        {entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : '-'}
                      </span>
                    </div>
                    {entry.modelAttribution && (
                      <p className="text-xs text-muted-foreground">Models: {entry.modelAttribution}</p>
                    )}
                    <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                      <div className="truncate">
                        <span className="text-muted-foreground">Hash: </span>
                        {entry.currentHash?.slice(0, 20)}...
                      </div>
                      <div className="truncate">
                        <span className="text-muted-foreground">Prev: </span>
                        {entry.previousHash ? `${entry.previousHash.slice(0, 20)}...` : 'genesis'}
                      </div>
                    </div>
                    {entry.payload && Object.keys(entry.payload).length > 0 && (
                      <details className="text-xs">
                        <summary className="text-muted-foreground cursor-pointer">Payload</summary>
                        <pre className="mt-1 p-2 bg-muted rounded overflow-x-auto">
                          {JSON.stringify(entry.payload, null, 2)}
                        </pre>
                      </details>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Reports Tab */}
          <TabsContent value="reports">
            <div className="space-y-6">
              {reconReport && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Scan className="w-4 h-4 text-blue-500" />
                      Reconnaissance Report
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 text-sm">
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <p className="text-xs text-muted-foreground">Context Completeness</p>
                        <p className="font-semibold">{((reconReport.contextCompletenessScore as number) * 100).toFixed(1)}%</p>
                      </div>
                      <div>
                        <p className="text-xs text-muted-foreground">Cross-Reference Coverage</p>
                        <p className="font-semibold">{((reconReport.crossReferenceCoverage as number) * 100).toFixed(1)}%</p>
                      </div>
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">Files Ingested</p>
                      <p>{reconReport.totalFilesIngested} / {reconReport.totalFilesRequired}</p>
                    </div>
                    {reconReport.modelAttribution && (
                      <div>
                        <p className="text-xs text-muted-foreground">Models</p>
                        <p className="text-xs">{JSON.stringify(reconReport.modelAttribution)}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>
              )}
              {threatReport && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-500" />
                      Threat Analysis Report
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 text-sm">
                    {threatReport.fixStrategies && (threatReport.fixStrategies as unknown[])?.length > 0 && (
                      <div>
                        <p className="text-xs text-muted-foreground mb-1">Fix Strategies: {(threatReport.fixStrategies as unknown[]).length}</p>
                      </div>
                    )}
                    {threatReport.attackTrees && (threatReport.attackTrees as unknown[])?.length > 0 && (
                      <div>
                        <p className="text-xs text-muted-foreground mb-1">Attack Trees: {(threatReport.attackTrees as unknown[]).length}</p>
                      </div>
                    )}
                    {threatReport.modelAttribution && (
                      <div>
                        <p className="text-xs text-muted-foreground">Models</p>
                        <p className="text-xs">{JSON.stringify(threatReport.modelAttribution)}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>
              )}
              {patch && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-purple-500" />
                      Proposed Patch
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 text-sm">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs">{patch.patchId}</span>
                      <Badge variant="secondary">{patch.gate1Status}</Badge>
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">Patch Checksum</p>
                      <p className="font-mono text-xs">{patch.patchChecksum?.slice(0, 40)}...</p>
                    </div>
                    {patch.hunks && (patch.hunks as unknown[])?.length > 0 && (
                      <div>
                        <p className="text-xs text-muted-foreground mb-1">Hunks: {(patch.hunks as unknown[]).length}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>
              )}
              {!reconReport && !threatReport && !patch && (
                <div className="text-center py-8 text-muted-foreground">
                  No reports available yet.
                </div>
              )}
            </div>
          </TabsContent>
        </Tabs>

        {/* Halt Reason */}
        {run.haltReason && (
          <Card className="border-red-300 bg-red-50 dark:bg-red-950/20">
            <CardHeader>
              <CardTitle className="text-base text-red-600 flex items-center gap-2">
                <XCircle className="w-4 h-4" />
                Pipeline Halted
              </CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-red-700 dark:text-red-400 font-mono">{run.haltReason}</p>
              <p className="text-xs text-red-500 mt-2">
                The system has halted in fail-closed mode. Human review is required before proceeding.
              </p>
            </CardContent>
          </Card>
        )}
      </main>
    </div>
  )
}
