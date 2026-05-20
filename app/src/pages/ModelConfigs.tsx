import { useNavigate } from 'react-router'
import { trpc } from '@/providers/trpc'
import { useAuth } from '@/hooks/useAuth'
import {
  ChevronLeft,
  Cpu,
  Settings,
  RefreshCw,
  Brain,
  Shield,
  Search,
  Lock,
  Loader2,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Switch } from '@/components/ui/switch'

const tierIcons: Record<string, typeof Brain> = {
  semantic_analyst: Brain,
  pattern_hunter: Search,
  strategic_reasoner: Shield,
  validator: Lock,
}

const tierColors: Record<string, string> = {
  semantic_analyst: 'text-blue-500',
  pattern_hunter: 'text-amber-500',
  strategic_reasoner: 'text-purple-500',
  validator: 'text-emerald-500',
}

export default function ModelConfigs() {
  const navigate = useNavigate()
  const utils = trpc.useUtils()
  useAuth({ redirectOnUnauthenticated: true })

  const { data: configs, isLoading } = trpc.sentinel.listModelConfigs.useQuery()
  const updateMutation = trpc.sentinel.updateModelConfig.useMutation({
    onSuccess: () => {
      utils.sentinel.listModelConfigs.invalidate()
    },
  })
  const refreshMutation = trpc.sentinel.refreshModelChains.useMutation({
    onSuccess: () => {
      utils.sentinel.listModelConfigs.invalidate()
    },
  })

  type ModelConfig = NonNullable<typeof configs>[number]
  const grouped = configs?.reduce<Record<string, ModelConfig[]>>((acc, c) => {
    const tierConfigs = acc[c.tier] ?? []
    tierConfigs.push(c)
    acc[c.tier] = tierConfigs
    return acc
  }, {})

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <header className="sticky top-0 z-50 border-b bg-white/80 dark:bg-gray-950/80 backdrop-blur-sm">
        <div className="max-w-5xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Button variant="ghost" size="sm" onClick={() => navigate('/')}>
              <ChevronLeft className="w-4 h-4 mr-1" />
              Back
            </Button>
            <Cpu className="w-6 h-6 text-emerald-600" />
            <h1 className="text-lg font-bold tracking-tight">Model Configuration</h1>
          </div>
          <Button variant="outline" size="sm" onClick={() => refreshMutation.mutate()} disabled={refreshMutation.isPending}>
            {refreshMutation.isPending ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <RefreshCw className="w-4 h-4 mr-2" />}
            Refresh Chains
          </Button>
        </div>
      </header>

      <main className="max-w-5xl mx-auto px-4 py-8 space-y-8">
        <div>
          <h2 className="text-2xl font-bold">Model Tier Routing</h2>
          <p className="text-muted-foreground mt-1">
            Configure the multi-model fallback chains for each tier in the Sentinel Loop pipeline.
          </p>
        </div>

        {isLoading && (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
          </div>
        )}

        {grouped && Object.entries(grouped).map(([tier, tierConfigs]) => {
          const Icon = tierIcons[tier] ?? Cpu
          const color = tierColors[tier] ?? 'text-gray-500'

          return (
            <Card key={tier}>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Icon className={`w-5 h-5 ${color}`} />
                  {tier.replace(/_/g, ' ').replace(/\b\w/g, (l) => l.toUpperCase())}
                  <Badge variant="secondary">{tierConfigs.length} models</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {[...tierConfigs].sort((a, b) => a.priority - b.priority).map((config) => (
                  <div key={config.configKey} className="flex items-center justify-between py-3 border-b last:border-0">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold">{config.modelName}</span>
                        {config.priority === 1 && (
                          <Badge className="bg-emerald-500 text-white text-xs">Primary</Badge>
                        )}
                        {config.priority === 2 && (
                          <Badge variant="outline" className="text-xs">Fallback</Badge>
                        )}
                      </div>
                      <div className="flex gap-3 text-xs text-muted-foreground">
                        <span>Priority: {config.priority}</span>
                        <span>Context: {config.contextWindow ? `${(config.contextWindow / 1000).toFixed(0)}k` : 'N/A'}</span>
                        <span>Temp: {config.temperature}</span>
                        <span>Timeout: {config.timeout}s</span>
                        <span>Retries: {config.maxRetries}</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-3">
                      <div className="flex items-center gap-2 text-sm">
                        <Switch
                          checked={config.isActive ?? true}
                          onCheckedChange={(checked) =>
                            updateMutation.mutate({
                              configKey: config.configKey,
                              isActive: checked,
                            })
                          }
                        />
                        <span className={config.isActive ? 'text-emerald-600' : 'text-muted-foreground'}>
                          {config.isActive ? 'Active' : 'Inactive'}
                        </span>
                      </div>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          )
        })}

        <Card className="bg-gray-900 text-white border-0">
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Settings className="w-4 h-4 text-emerald-400" />
              Fallback Chain Behavior
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            <p className="text-gray-300">
              When a model in a tier fails, the system automatically routes to the next model
              in the fallback chain. If ALL models in a tier are exhausted, the system
              <span className="text-red-400 font-semibold"> FAILS-CLOSED </span>
              and halts the pipeline.
            </p>
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-gray-300">
                <span className="w-6 h-6 rounded bg-emerald-500/20 text-emerald-400 flex items-center justify-center text-xs font-bold">1</span>
                Route to primary model for the tier
              </div>
              <div className="flex items-center gap-2 text-gray-300">
                <span className="w-6 h-6 rounded bg-amber-500/20 text-amber-400 flex items-center justify-center text-xs font-bold">2</span>
                On failure, auto-fallback to next priority
              </div>
              <div className="flex items-center gap-2 text-gray-300">
                <span className="w-6 h-6 rounded bg-red-500/20 text-red-400 flex items-center justify-center text-xs font-bold">3</span>
                If ALL models are exhausted, HALT pipeline
              </div>
            </div>
          </CardContent>
        </Card>
      </main>
    </div>
  )
}
