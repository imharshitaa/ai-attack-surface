import { Bot, Send, User } from 'lucide-react'
import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { api } from '../lib/api'
import type { ChatSource } from '../lib/types'

interface Message {
  role: 'user' | 'assistant'
  text: string
  sources?: ChatSource[]
  provider?: string
}

const SUGGESTIONS = [
  'Summarize open findings by severity',
  'What threats map to prompt injection?',
  'Which assets are publicly exposed?',
  'Tell me about Jupyter notebook exposure',
]

export function AICopilotPage() {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      text: 'I can answer questions grounded in this deployment’s stored assets, findings, and threat library. I will not invent evidence, vulnerabilities, or risk scores — if I don’t have a record for something, I’ll say so.',
    },
  ])
  const [input, setInput] = useState('')

  const chat = useMutation({
    mutationFn: (message: string) => api.copilotChat(message),
    onSuccess: (data) => {
      setMessages((m) => [...m, { role: 'assistant', text: data.answer, sources: data.sources, provider: data.provider }])
    },
    onError: (err) => {
      setMessages((m) => [...m, { role: 'assistant', text: `Error: ${err instanceof Error ? err.message : 'request failed'}` }])
    },
  })

  const send = (text: string) => {
    const trimmed = text.trim()
    if (!trimmed || chat.isPending) return
    setMessages((m) => [...m, { role: 'user', text: trimmed }])
    setInput('')
    chat.mutate(trimmed)
  }

  return (
    <div className="flex h-[calc(100vh-180px)] min-h-[500px] flex-col">
      <PageHeader
        title="AI Copilot"
        description="Grounded Q&A over this deployment's real data. Answers cite the specific assets/findings/threats used — never fabricated."
      />

      <Card className="flex flex-1 flex-col overflow-hidden">
        <CardContent className="flex-1 space-y-4 overflow-y-auto">
          {messages.map((m, i) => (
            <div key={i} className={`flex gap-2.5 ${m.role === 'user' ? 'flex-row-reverse' : ''}`}>
              <div
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${
                  m.role === 'user' ? 'bg-accent-cyan/15 text-accent-cyan' : 'bg-accent-violet/15 text-accent-violet'
                }`}
              >
                {m.role === 'user' ? <User size={14} /> : <Bot size={14} />}
              </div>
              <div className={`max-w-[75%] space-y-1.5 ${m.role === 'user' ? 'items-end text-right' : ''}`}>
                <div
                  className={`rounded-xl px-3.5 py-2.5 text-sm whitespace-pre-wrap ${
                    m.role === 'user' ? 'bg-accent-cyan/10 text-text-primary' : 'bg-surface-2 text-text-secondary'
                  }`}
                >
                  {m.text}
                </div>
                {m.sources && m.sources.length > 0 && (
                  <div className="flex flex-wrap justify-end gap-1.5">
                    {m.sources.map((s) => (
                      <Badge key={`${s.type}-${s.id}`}>
                        {s.type}: {s.label}
                      </Badge>
                    ))}
                  </div>
                )}
                {m.provider && <p className="text-[10px] uppercase tracking-wide text-text-muted">via {m.provider}</p>}
              </div>
            </div>
          ))}
          {chat.isPending && <p className="text-xs text-text-muted">Thinking…</p>}
        </CardContent>

        <div className="border-t border-border-soft p-3">
          {messages.length <= 1 && (
            <div className="mb-2 flex flex-wrap gap-1.5">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s}
                  onClick={() => send(s)}
                  className="rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-secondary hover:bg-surface-3"
                >
                  {s}
                </button>
              ))}
            </div>
          )}
          <form
            onSubmit={(e) => {
              e.preventDefault()
              send(input)
            }}
            className="flex items-center gap-2"
          >
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about assets, findings, or threats…"
              className="flex-1 rounded-lg border border-border bg-surface-2 px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent-violet focus:outline-none"
            />
            <Button type="submit" variant="primary" disabled={chat.isPending || !input.trim()}>
              <Send size={14} />
            </Button>
          </form>
        </div>
      </Card>
    </div>
  )
}
