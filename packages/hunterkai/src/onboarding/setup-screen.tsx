/**
 * The setup flow of the interactive app: what HunterKai does and never does, folder trust, the
 * mode (offline, own key, local model, inside an agent), the key, the spending cap, and a first
 * scan. It opens with `/setup`. The first start shows only its first screen: one Enter saves the
 * defaults and scans, and everything else can wait or is one choice away. A version of the app that
 * calls no model of its own (`features.ts`) offers only offline and inside an agent, so the steps
 * about a provider, a local model, a key and a cap cannot be reached.
 *
 * Nothing is written until the last step, and nothing is probed on its own: local model servers
 * are asked for their models only when the user picks "check now", and an agent host is changed
 * only after the user saw the exact command and said yes. A key is typed into a masked field and
 * never rendered.
 *
 * @module
 */

import { Box, Text } from 'ink';
import { useEffect, useRef, useState, type ReactNode } from 'react';

import { KEY_ENV_VARS } from '../byok/keys.js';
import type { McpHost } from '../commands/mcp.js';
import { checkBaseUrl, configFile, type ProviderId } from '../config.js';
import { errorMessage } from '../errors.js';
import { usesOwnModel, type AppFeatures } from '../features.js';
import type { KeyHint } from '../tui/key-hints.js';
import { Heading } from '../tui/logo.js';
import type { ModelSettings, RepositoryState, SetupServices } from '../tui/services.js';
import { displayLine } from '../tui/sanitize.js';
import { HOLDS_RECORDS } from '../tui/scan-words.js';
import { STARTING } from '../tui/terminal.js';
import { FRAME_COLUMNS } from '../tui/text-rows.js';
import { theme } from '../tui/theme.js';
import { MaskedField, ONLY_YES_OR_NO, SelectList, TextField, Words, useColumns, useContinue, useRows, useYesNo, type SelectItem, type SelectListProps } from '../tui/widgets.js';
import { AGENT_HOSTS, AGENT_HOST_NAMES } from './agent-install.js';
import { pushRuleCommand, type PushRule } from './push-rule.js';
import {
  APP_MODE_LABELS,
  availableModes,
  effectiveMode,
  formatDollars,
  parseBudget,
  type AppMode,
  type AppSettings,
} from './app-settings.js';
import { LOCAL_SERVERS, checkLocalUrl, type LocalProbe } from './local-models.js';
import { Keys, useAir } from './keys.js';
import { checkModelId, configFileAccess, defaultModel, type SetupChoices } from './setup-choices.js';
import { Welcome, type FirstAnswer } from './welcome.js';

/** Props of [`SetupScreen`]. */
export interface SetupScreenProps {
  services: SetupServices;
  /** The current settings, for defaults. */
  settings: AppSettings;
  /** What this version of the app offers. */
  features: AppFeatures;
  firstRun: boolean;
  /** Open at the question about the agent, because that is what a person chose. */
  connectsAgent?: boolean;
  /** HunterKai asks npm once a day for newer versions, so the first screen says it. */
  asksForUpdates?: boolean;
  onComplete: (choices: SetupChoices, firstScan: boolean) => void;
  onCancel: () => void;
}

type StepId =
  | 'loading'
  | 'welcome'
  | 'trust'
  | 'mode'
  | 'provider'
  | 'base-url'
  | 'model'
  | 'key'
  | 'key-replace'
  | 'local-consent'
  | 'local-probing'
  | 'local-pick'
  | 'local-url'
  | 'local-model'
  | 'agent-host'
  | 'agent-preview'
  | 'agent-running'
  | 'agent-result'
  | 'push-rule'
  | 'budget'
  | 'finish';

/** Steps that only wait; going back skips them. */
const TRANSIENT: ReadonlySet<StepId> = new Set(['loading', 'local-probing', 'agent-running']);

interface Draft {
  repo: RepositoryState | undefined;
  /** The answer to the question about trust; without one, the folder stays as it is. */
  trustFolder: boolean | undefined;
  mode: AppMode;
  model: ModelSettings | undefined;
  providerId: ProviderId;
  modelId: string;
  baseUrl: string | undefined;
  /** True when a key was typed in this setup (the key itself is kept in a ref, never in state). */
  keyTyped: boolean;
  probes: LocalProbe[];
  agentHost: McpHost | undefined;
  agentLines: string[];
  agentOk: boolean | undefined;
  /** What is said about the rule to check before a push; absent while it is being found out. */
  pushRule: PushRule | undefined;
  budgetUsd: number;
  error: string | undefined;
}

const DEFAULT_OPENAI_BASE_URL = 'https://api.openai.com/v1';

const GO_BACK: KeyHint = { key: 'Esc', does: 'back' };

/** The smallest window in which the rule for an agent stands below the frame: with fewer rows its beginning would leave the window. */
const RULE_ROWS = 44;
const RULE_COLUMNS = 80;

function Title({ children }: { children: string }): ReactNode {
  const columns = useColumns();
  return (
    <Box marginBottom={useAir()}>
      <Heading width={columns - FRAME_COLUMNS}>{children}</Heading>
    </Box>
  );
}

function Hint({ children }: { children: string }): ReactNode {
  return <Words dimColor>{children}</Words>;
}

/** Between two parts of a step. */
function Gap(): ReactNode {
  return <Box height={useAir()} />;
}

/** The choices of a step, with the keys for them below. */
function Choices<T>(props: SelectListProps<T>): ReactNode {
  return (
    <Box flexDirection="column">
      <SelectList {...props} />
      <Keys hints={[{ key: 'Enter', does: 'choose' }, { key: '↑↓', does: 'move' }, GO_BACK]} />
    </Box>
  );
}

/** Below a field to type in. */
function FieldKeys(): ReactNode {
  return <Keys hints={[{ key: 'Enter', does: 'continue' }, GO_BACK]} />;
}

function Continue({ does = 'continue', onContinue, onBack }: { does?: string; onContinue: () => void; onBack: () => void }): ReactNode {
  useContinue(onContinue, onBack);
  return <Keys hints={[{ key: 'Enter', does }, GO_BACK]} />;
}

function YesNo({ question, onAnswer }: { question: string; onAnswer: (yes: boolean) => void }): ReactNode {
  const [unclear, setUnclear] = useState(false);
  useYesNo(onAnswer, true, () => setUnclear(true));
  return (
    <Box flexDirection="column" marginTop={useAir()}>
      <Words bold>{question}</Words>
      <Keys hints={[{ key: 'y', does: 'yes' }, { key: 'n', does: 'no' }]} />
      {unclear ? <Words>{ONLY_YES_OR_NO}</Words> : null}
    </Box>
  );
}

/** The setup screen. */
export function SetupScreen({ services, settings, features, firstRun, connectsAgent = false, asksForUpdates, onComplete, onCancel }: SetupScreenProps): ReactNode {
  const [stack, setStack] = useState<StepId[]>(['loading']);
  const [draft, setDraft] = useState<Draft>({
    repo: undefined,
    trustFolder: undefined,
    mode: connectsAgent ? 'agent' : effectiveMode(settings.mode, features),
    model: undefined,
    providerId: 'anthropic',
    modelId: '',
    baseUrl: undefined,
    keyTyped: false,
    probes: [],
    agentHost: settings.agent_host,
    agentLines: [],
    agentOk: undefined,
    pushRule: undefined,
    budgetUsd: settings.budget_usd,
    error: undefined,
  });
  const key = useRef<string | undefined>(undefined);
  const step = stack.at(-1) ?? 'welcome';
  const [columns, rows] = [useColumns(), useRows()];
  const hasRoomForRule = columns >= RULE_COLUMNS && rows >= RULE_ROWS;
  const patch = (change: Partial<Draft>): void => setDraft((d) => ({ ...d, ...change }));
  const go = (next: StepId): void => setStack((s) => [...s.filter((id) => !TRANSIENT.has(id)), next]);
  const back = (): void => {
    const kept = stack.filter((id) => !TRANSIENT.has(id));
    if (kept.length <= 1) onCancel();
    else setStack(kept.slice(0, -1));
  };

  // Load the folder's trust state and the configured provider.
  useEffect(() => {
    let live = true;
    void (async () => {
      const change: Partial<Draft> = {};
      try {
        const repo = await services.repository(services.cwd);
        change.repo = repo;
      } catch (error) {
        change.error = `cannot read this folder: ${displayLine(errorMessage(error), 500)}`;
      }
      try {
        const model = await services.modelSettings();
        change.model = model;
        change.providerId = model.provider;
        change.modelId = model.model ?? '';
        change.baseUrl = model.baseUrl;
      } catch (error) {
        change.error = `cannot read the configuration: ${displayLine(errorMessage(error), 500)}`;
      }
      if (!live) return;
      patch(change);
      setStack([connectsAgent ? 'agent-host' : 'welcome']);
    })();
    return () => {
      live = false;
    };
  }, []);

  const chooseProvider = async (providerId: ProviderId): Promise<void> => {
    let model: ModelSettings | undefined;
    try {
      model = await services.modelSettings(providerId);
    } catch {
      model = undefined;
    }
    key.current = undefined;
    patch({
      providerId,
      model,
      modelId: model?.model ?? defaultModel(providerId) ?? '',
      baseUrl: providerId === 'openai' ? (model?.baseUrl ?? DEFAULT_OPENAI_BASE_URL) : undefined,
      keyTyped: false,
    });
    go(providerId === 'openai' ? 'base-url' : 'model');
  };

  const probe = (): void => {
    go('local-probing');
    void services
      .probeLocalServers()
      .then((probes) => patch({ probes }))
      .catch((error: unknown) => patch({ probes: [], error: displayLine(errorMessage(error), 500) }))
      .finally(() => go('local-pick'));
  };

  const previewAgent = (host: McpHost): void => {
    patch({ agentHost: host, agentLines: [], agentOk: undefined });
    go('agent-preview');
    void services
      .installAgent(host, true)
      .then((result) => patch({ agentLines: result.lines, agentOk: result.ok ? undefined : false }))
      .catch((error: unknown) => patch({ agentLines: [displayLine(errorMessage(error), 1000)], agentOk: false }));
  };

  const runAgentInstall = (): void => {
    const host = draft.agentHost;
    if (!host) return;
    go('agent-running');
    void services
      .installAgent(host, false)
      .then((result) => patch({ agentLines: result.lines, agentOk: result.ok }))
      .catch((error: unknown) => patch({ agentLines: [displayLine(errorMessage(error), 1000)], agentOk: false }))
      .finally(() => go('agent-result'));
  };

  /** Show where the rule goes that asks the agent to check before it pushes, or write it there after a yes. */
  const offerPushRule = (write: boolean): void => {
    const host = draft.agentHost;
    if (!host) return;
    patch({ pushRule: undefined });
    if (!write) go('push-rule');
    void services
      .pushRule(host, write)
      .then((rule) => patch({ pushRule: rule }))
      .catch((error: unknown) => patch({ pushRule: { next: 'say', lines: [displayLine(errorMessage(error), 1000)] } }));
  };

  const afterModel = (): void => {
    if (draft.mode === 'local') go('budget');
    else go('key');
  };

  const finish = (firstScan: boolean): void => {
    const repo = draft.repo;
    const choices: SetupChoices = {
      root: repo?.root ?? services.cwd,
      ...(repo?.canTrust && draft.trustFolder !== undefined ? { trustFolder: draft.trustFolder } : {}),
      mode: draft.mode,
      budgetUsd: draft.budgetUsd,
    };
    if (draft.mode === 'byok') {
      choices.provider = {
        id: draft.providerId,
        model: draft.modelId,
        ...(draft.providerId === 'openai' && draft.baseUrl ? { baseUrl: draft.baseUrl } : {}),
        ...(key.current ? { key: key.current } : {}),
      };
    } else if (draft.mode === 'local' && draft.baseUrl) {
      choices.provider = { id: 'openai', model: draft.modelId, baseUrl: draft.baseUrl };
    } else if (draft.mode === 'agent' && draft.agentHost) {
      choices.agentHost = draft.agentHost;
    }
    key.current = undefined;
    onComplete(choices, firstScan);
  };

  const folder = displayLine(draft.repo?.root ?? services.cwd, 500);
  const trusted = draft.trustFolder ?? draft.repo?.trusted ?? false;
  /** A scan of this folder is refused, so the setup does not offer it. */
  const holdsRecords = draft.repo?.holdsRecords === true;
  /** The rule for an agent that keeps it in its app. It stands below the frame, where a copy of it has no border in it. */
  const pasted = step === 'push-rule' && draft.pushRule?.next === 'paste' && hasRoomForRule ? draft.pushRule.lines : undefined;
  let body: ReactNode;

  switch (step) {
    case 'loading':
      body = <Hint>Reading your settings…</Hint>;
      break;

    case 'welcome':
      body = (
        <Welcome
          features={features}
          asksForUpdates={asksForUpdates === true}
          error={draft.error}
          onStart={() => go('trust')}
          onLeave={back}
          {...(firstRun
            ? { first: { folder, holdsRecords, onAnswer: (answer: FirstAnswer) => (answer === 'settings' ? go('trust') : finish(answer === 'scan')) } }
            : {})}
        />
      );
      break;

    case 'trust': {
      const repo = draft.repo;
      body = (
        <Box flexDirection="column">
          <Title>Do you trust the files in this folder?</Title>
          <Words>{folder}</Words>
          <Words>
            A folder can bring its own settings for HunterKai, in .hunterkai: for example findings that somebody dismissed. They
            can hide findings, so HunterKai uses them only in a folder you trust. It never runs the code either way.
          </Words>
          {repo && !repo.canTrust ? (
            <Box flexDirection="column">
              <Words color={theme.warning}>
                Trust cannot be recorded here: your HunterKai configuration directory lies inside this folder. It stays untrusted.
              </Words>
              <Continue onContinue={() => go('mode')} onBack={back} />
            </Box>
          ) : (
            <>
              <Gap />
              <Choices<boolean>
                items={[
                  { value: true, label: 'Yes, I trust this folder' },
                  { value: false, label: 'No, scan it without its settings' },
                ]}
                initialIndex={trusted ? 0 : 1}
                onSelect={(answer) => {
                  patch({ trustFolder: answer });
                  go('mode');
                }}
                onCancel={back}
              />
            </>
          )}
        </Box>
      );
      break;
    }

    case 'mode': {
      const modes = availableModes(features);
      const all: Array<SelectItem<AppMode>> = [
        { value: 'offline', label: 'Offline', hint: 'the engine only: zero model calls, your code stays on this machine' },
        { value: 'byok', label: 'My own API key', hint: 'Anthropic, or an OpenAI-compatible server; you set a spending cap' },
        { value: 'local', label: 'A local model', hint: 'a model server on this machine, checked only when you ask' },
        { value: 'agent', label: 'Use HunterKai inside my agent', hint: `${AGENT_HOST_NAMES} calls HunterKai over MCP and sends what it reads to its own provider` },
      ];
      const items = all.filter((item) => modes.includes(item.value));
      body = (
        <Box flexDirection="column">
          <Title>{usesOwnModel(features) ? 'How should HunterKai use models?' : 'How do you want to use HunterKai?'}</Title>
          <Choices<AppMode>
            items={items}
            initialIndex={Math.max(0, items.findIndex((i) => i.value === draft.mode))}
            onSelect={(mode) => {
              patch({ mode, error: undefined });
              if (mode === 'offline') go('finish');
              else if (mode === 'byok') go('provider');
              else if (mode === 'local') go('local-consent');
              else go('agent-host');
            }}
            onCancel={back}
          />
        </Box>
      );
      break;
    }

    case 'provider':
      body = (
        <Box flexDirection="column">
          <Title>Which provider?</Title>
          <Choices<ProviderId>
            items={[
              { value: 'anthropic', label: 'Anthropic', hint: 'the Messages API' },
              { value: 'openai', label: 'OpenAI-compatible', hint: 'OpenAI, or any server with the Chat Completions API' },
            ]}
            initialIndex={draft.providerId === 'openai' ? 1 : 0}
            onSelect={(id) => void chooseProvider(id)}
            onCancel={back}
          />
        </Box>
      );
      break;

    case 'base-url':
      body = (
        <Box flexDirection="column">
          <Title>API base URL</Title>
          <Hint>https, or plain http to this machine only. HunterKai sends code to this address and nowhere else.</Hint>
          <TextField
            initialValue={draft.baseUrl ?? DEFAULT_OPENAI_BASE_URL}
            onSubmit={(value) => {
              try {
                patch({ baseUrl: checkBaseUrl(value.trim()) });
              } catch (error) {
                return displayLine(errorMessage(error), 300);
              }
              go('model');
              return undefined;
            }}
            onCancel={back}
          />
          <FieldKeys />
        </Box>
      );
      break;

    case 'model':
    case 'local-model':
      body = (
        <Box flexDirection="column">
          <Title>Model id</Title>
          <Hint>
            {step === 'local-model'
              ? 'The name of the model as your local server lists it.'
              : 'Every call is priced from a dated price table before it is sent; a model without a price is not called.'}
          </Hint>
          <TextField
            initialValue={draft.modelId}
            placeholder="model id"
            onSubmit={(value) => {
              const problem = checkModelId(value);
              if (problem) return problem;
              patch({ modelId: value.trim() });
              if (step === 'local-model') go('budget');
              else afterModel();
              return undefined;
            }}
            onCancel={back}
          />
          <FieldKeys />
        </Box>
      );
      break;

    case 'key': {
      const variable = KEY_ENV_VARS[draft.providerId];
      const source = draft.model?.provider === draft.providerId ? draft.model.keySource : undefined;
      const name = draft.providerId === 'anthropic' ? 'Anthropic' : 'OpenAI-compatible';
      if (source === 'environment') {
        body = (
          <Box flexDirection="column">
            <Title>{`${name} key`}</Title>
            <Words>{`Your key is read from ${variable}. The environment takes precedence over a saved key.`}</Words>
            <Continue onContinue={() => go('budget')} onBack={back} />
          </Box>
        );
      } else if (source === 'config' && !draft.keyTyped) {
        body = (
          <Box flexDirection="column">
            <Title>{`${name} key`}</Title>
            <Words>A key is already saved in your configuration.</Words>
            <Gap />
            <Choices<'keep' | 'replace'>
              items={[
                { value: 'keep', label: 'Keep the saved key' },
                { value: 'replace', label: 'Replace it' },
              ]}
              onSelect={(choice) => go(choice === 'keep' ? 'budget' : 'key-replace')}
              onCancel={back}
            />
          </Box>
        );
      } else {
        body = <KeyEntry name={name} variable={variable} file={configFile(services.configDir)} platform={services.platform} onKey={(value) => {
          key.current = value;
          patch({ keyTyped: true });
          go('budget');
        }} onBack={back} />;
      }
      break;
    }

    case 'key-replace':
      body = (
        <KeyEntry
          name={draft.providerId === 'anthropic' ? 'Anthropic' : 'OpenAI-compatible'}
          variable={KEY_ENV_VARS[draft.providerId]}
          file={configFile(services.configDir)}
          platform={services.platform}
          onKey={(value) => {
            key.current = value;
            patch({ keyTyped: true });
            go('budget');
          }}
          onBack={back}
        />
      );
      break;

    case 'local-consent':
      body = (
        <Box flexDirection="column">
          <Title>A local model</Title>
          <Words>HunterKai can look for a model server on this machine. It checks only now, once, and only these addresses:</Words>
          {LOCAL_SERVERS.map((server) => (
            <Words key={server.id}>{`  ${server.name.padEnd(10)} ${server.baseUrl}`}</Words>
          ))}
          <Hint>Nothing is sent anywhere else.</Hint>
          <Gap />
          <Choices<'check' | 'url'>
            items={[
              { value: 'check', label: 'Check now' },
              { value: 'url', label: 'Enter the address of another local server' },
            ]}
            onSelect={(choice) => (choice === 'check' ? probe() : go('local-url'))}
            onCancel={back}
          />
        </Box>
      );
      break;

    case 'local-probing':
      body = <Hint>{`Checking ${LOCAL_SERVERS.map((s) => s.baseUrl).join(' and ')}…`}</Hint>;
      break;

    case 'local-pick': {
      type Pick = { kind: 'model'; baseUrl: string; model: string } | { kind: 'again' } | { kind: 'url' };
      const items: Array<SelectItem<Pick>> = [];
      for (const result of draft.probes) {
        if (!result.reachable) continue;
        for (const model of result.models) {
          items.push({ value: { kind: 'model', baseUrl: result.server.baseUrl, model }, label: `${result.server.name}: ${model}` });
        }
      }
      const found = items.length;
      items.push({ value: { kind: 'again' }, label: 'Check again' }, { value: { kind: 'url' }, label: 'Enter the address of another local server' });
      body = (
        <Box flexDirection="column">
          <Title>{found > 0 ? 'Choose a local model' : 'No local model found'}</Title>
          {draft.probes.map((result) => (
            <Words key={result.server.id} dimColor>
              {result.reachable
                ? `  ${result.server.name}: running, ${result.models.length} model${result.models.length === 1 ? '' : 's'}`
                : `  ${result.server.name}: ${result.reason}`}
            </Words>
          ))}
          <Gap />
          <Choices<Pick>
            items={items}
            onSelect={(pick) => {
              if (pick.kind === 'again') probe();
              else if (pick.kind === 'url') go('local-url');
              else {
                patch({ baseUrl: pick.baseUrl, modelId: pick.model });
                go('budget');
              }
            }}
            onCancel={back}
          />
        </Box>
      );
      break;
    }

    case 'local-url':
      body = (
        <Box flexDirection="column">
          <Title>Address of your local server</Title>
          <Hint>Its OpenAI-compatible API on this machine, for example http://localhost:8080/v1</Hint>
          <TextField
            initialValue={draft.mode === 'local' && draft.baseUrl ? draft.baseUrl : ''}
            placeholder="http://localhost:8080/v1"
            onSubmit={(value) => {
              const checked = checkLocalUrl(value);
              if ('error' in checked) return checked.error;
              patch({ baseUrl: checked.url, modelId: '' });
              go('local-model');
              return undefined;
            }}
            onCancel={back}
          />
          <FieldKeys />
        </Box>
      );
      break;

    case 'agent-host':
      body = (
        <Box flexDirection="column">
          <Title>Which agent?</Title>
          <Hint>
            Your agent calls HunterKai's tools over MCP and does the judging with its own model. What it reads, the findings
            and the code they quote included, it sends to its own provider.
          </Hint>
          <Gap />
          <Choices<McpHost>
            items={AGENT_HOSTS.map((host) => ({ value: host.id, label: host.name }))}
            initialIndex={Math.max(0, AGENT_HOSTS.findIndex((h) => h.id === draft.agentHost))}
            onSelect={previewAgent}
            onCancel={back}
          />
        </Box>
      );
      break;

    case 'agent-preview':
      body = (
        <Box flexDirection="column">
          <Title>Register HunterKai with your agent</Title>
          {draft.agentLines.length === 0 && draft.agentOk === undefined ? <Hint>Preparing…</Hint> : null}
          {/* The command to say yes to, with every space it has. */}
          {draft.agentLines.map((line, i) => (
            <Text key={i}>{`  ${line}`}</Text>
          ))}
          {draft.agentOk === false ? (
            <Box flexDirection="column">
              <Words>This cannot run from here.</Words>
              <Continue does="continue without it" onContinue={() => go('finish')} onBack={back} />
            </Box>
          ) : draft.agentLines.length > 0 ? (
            <YesNo
              question="Run this now?"
              onAnswer={(yes) => {
                if (yes) runAgentInstall();
                else {
                  patch({
                    agentLines: [`Not registered. Run it later with: hunterkai mcp install --host ${draft.agentHost ?? 'claude-code'}`],
                    agentOk: false,
                  });
                  go('agent-result');
                }
              }}
            />
          ) : null}
        </Box>
      );
      break;

    case 'agent-running':
      body = <Hint>Registering…</Hint>;
      break;

    case 'agent-result':
      body = (
        <Box flexDirection="column">
          <Title>{draft.agentOk ? 'Registered' : 'Not registered'}</Title>
          {draft.agentLines.map((line, i) => (
            <Words key={i} color={draft.agentOk ? undefined : theme.warning}>{`  ${line}`}</Words>
          ))}
          <Continue onContinue={() => (draft.agentOk ? offerPushRule(false) : go('finish'))} onBack={back} />
        </Box>
      );
      break;

    case 'push-rule':
      body = (
        <PushRuleStep
          host={draft.agentHost ?? 'claude-code'}
          rule={draft.pushRule}
          pasted={pasted !== undefined}
          onYes={() => offerPushRule(true)}
          onNo={(line) => patch({ pushRule: { next: 'say', lines: [line] } })}
          onContinue={() => go('finish')}
          onBack={back}
        />
      );
      break;

    case 'budget':
      body = (
        <Box flexDirection="column">
          <Title>Spending cap</Title>
          <Words>
            The most HunterKai may spend on model calls in one session, in US dollars. A call is sent only while what was spent
            plus its worst-case cost stays within the cap. Change it later with /budget.
          </Words>
          <TextField
            initialValue={String(draft.budgetUsd)}
            onSubmit={(value) => {
              const parsed = parseBudget(value);
              if ('error' in parsed) return parsed.error;
              patch({ budgetUsd: parsed.usd });
              go('finish');
              return undefined;
            }}
            onCancel={back}
          />
          <FieldKeys />
        </Box>
      );
      break;

    case 'finish': {
      const lines: string[] = [];
      if (draft.repo?.canTrust) lines.push(`This folder: ${trusted ? 'trusted' : 'not trusted, its settings for HunterKai are ignored'}`);
      lines.push(`Mode: ${APP_MODE_LABELS[draft.mode]}`);
      if (draft.mode === 'byok') {
        lines.push(`Model: ${draft.providerId}/${displayLine(draft.modelId, 200)}${draft.baseUrl && draft.providerId === 'openai' ? ` at ${displayLine(draft.baseUrl, 300)}` : ''}`);
        lines.push(`Key: ${draft.keyTyped ? 'the key you typed (saved, never shown)' : draft.model?.keySource === 'environment' ? `from ${KEY_ENV_VARS[draft.providerId]}` : 'the saved key'}`);
      }
      if (draft.mode === 'local') lines.push(`Local model: ${displayLine(draft.modelId, 200)} at ${displayLine(draft.baseUrl ?? '', 300)}`);
      if (draft.mode === 'agent') lines.push(`Agent: ${AGENT_HOSTS.find((h) => h.id === draft.agentHost)?.name ?? 'none'}${draft.agentOk ? ' (registered)' : ''}`);
      if (draft.mode === 'byok' || draft.mode === 'local') lines.push(`Spending cap: ${formatDollars(draft.budgetUsd)}`);
      body = (
        <Box flexDirection="column">
          <Title>Ready</Title>
          {lines.map((line) => (
            <Words key={line}>{`  ${line}`}</Words>
          ))}
          <Hint>{`${holdsRecords ? 'Enter' : 'Your choice here'} saves this in ${displayLine(services.configDir, 500)}, outside every repository.`}</Hint>
          <Gap />
          {holdsRecords ? (
            <Box flexDirection="column">
              <Words color={theme.warning}>{HOLDS_RECORDS}</Words>
              <Continue does="save it" onContinue={() => finish(false)} onBack={back} />
            </Box>
          ) : (
            <Box flexDirection="column">
              <Words bold>Scan this folder now?</Words>
              <Choices<boolean>
                items={[
                  { value: true, label: 'Scan now', hint: 'this changes nothing in the folder' },
                  { value: false, label: 'Not now' },
                ]}
                onSelect={finish}
                onCancel={back}
              />
            </Box>
          )}
        </Box>
      );
      break;
    }
  }

  // On a first start the line that the app began with stays until there is something to ask.
  if (firstRun && step === 'loading') return <Text>{STARTING}</Text>;
  // The first screen of a first start stands alone.
  if (firstRun && step === 'welcome') return body;
  const frame = (
    <Box flexDirection="column" borderStyle="round" borderColor={theme.muted} paddingX={1}>
      <Hint>Setup · saved at the end</Hint>
      <Box key={step} marginTop={1}>
        {body}
      </Box>
    </Box>
  );
  if (pasted === undefined) return frame;
  return (
    <Box flexDirection="column">
      {frame}
      <Text>{pasted.join('\n')}</Text>
    </Box>
  );
}

interface PushRuleStepProps {
  host: McpHost;
  /** Absent while HunterKai finds out where the rule goes, and while it writes. */
  rule: PushRule | undefined;
  /** The rule stands below the frame. */
  pasted: boolean;
  onYes: () => void;
  onNo: (line: string) => void;
  onContinue: () => void;
  onBack: () => void;
}

/** One question after an agent was registered: shall it check its changes before it pushes, in all projects? */
function PushRuleStep({ host, rule, pasted, onYes, onNo, onContinue, onBack }: PushRuleStepProps): ReactNode {
  const name = AGENT_HOSTS.find((h) => h.id === host)?.name ?? host;
  const command = pushRuleCommand(host);
  let part: ReactNode;
  if (rule === undefined) part = <Hint>Preparing…</Hint>;
  else if (rule.next === 'say') {
    part = (
      <Box flexDirection="column">
        {rule.lines.map((line, i) => (
          <Words key={i}>{`  ${line}`}</Words>
        ))}
        <Continue onContinue={onContinue} onBack={onBack} />
      </Box>
    );
  } else if (rule.next === 'paste') {
    part = (
      <Box flexDirection="column">
        <Words>
          {`${name} keeps rules for all projects in its app. For one that asks it to check its changes before it pushes, open Customize, then Rules, and paste ${pasted ? 'the text below this box there.' : 'the text there that this command shows:'}`}
        </Words>
        {pasted ? null : <Text>{`  ${command}`}</Text>}
        <Continue onContinue={onContinue} onBack={onBack} />
      </Box>
    );
  } else {
    part = (
      <Box flexDirection="column">
        {/* The place to say yes to, with every space it has. */}
        {rule.lines.map((line, i) => (
          <Text key={i}>{`  ${line}`}</Text>
        ))}
        <Gap />
        <Hint>
          {`HunterKai would write a short rule there. It asks the agent to run \`hunterkai check\` once before it pushes, to read the code of each finding first, and to tell you what is left. An agent can overlook a rule. To read it before you decide: ${command} --dry-run`}
        </Hint>
        <YesNo
          question={`Shall ${name} check its changes before it pushes, in all your projects?`}
          onAnswer={(yes) => (yes ? onYes() : onNo(`Not written. Do it later with: ${command}`))}
        />
      </Box>
    );
  }
  return (
    <Box flexDirection="column">
      <Title>Check before each push</Title>
      {part}
    </Box>
  );
}

interface KeyEntryProps {
  name: string;
  variable: string;
  file: string;
  platform: NodeJS.Platform;
  onKey: (key: string) => void;
  onBack: () => void;
}

function KeyEntry({ name, variable, file, platform, onKey, onBack }: KeyEntryProps): ReactNode {
  return (
    <Box flexDirection="column">
      <Title>{`Your ${name} API key`}</Title>
      <Words>
        {`Paste or type it. It is never shown. It is saved in ${displayLine(file, 500)}, outside every repository, ${configFileAccess(platform)}.`}
      </Words>
      <Hint>{`${variable} in the environment takes precedence. A generic provider variable is never read.`}</Hint>
      <MaskedField
        onSubmit={(value) => {
          const trimmed = value.trim();
          if (trimmed.length < 8) return 'that is too short to be an API key';
          onKey(trimmed);
          return undefined;
        }}
        onCancel={onBack}
      />
      <FieldKeys />
    </Box>
  );
}
